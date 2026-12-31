/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "ForegroundDialog.h"

#include <QDeadlineTimer>
#include <QDialog>
#include <QSet>
#include <QTimer>

#include <chrono>

#undef NOMINMAX
#define NOMINMAX
#include <windows.h>

namespace
{
    using namespace std::chrono_literals;

    // Windows keeps a background process from taking the foreground, unless it shares the input queue of
    // the window that has it. Without this the dialog stays hidden behind the browser.
    bool takeForeground(HWND window, HWND previousWindow)
    {
        const auto ownThread = GetCurrentThreadId();
        const auto foregroundThread = GetWindowThreadProcessId(previousWindow, nullptr);
        const auto attached = foregroundThread != 0 && foregroundThread != ownThread
                              && AttachThreadInput(foregroundThread, ownThread, TRUE);
        SetForegroundWindow(window);
        // The call above gives the dialog the keyboard focus, but can leave it below the browser window
        constexpr UINT flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
        SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, flags);
        SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
        if (attached) {
            AttachThreadInput(foregroundThread, ownThread, FALSE);
        }
        return GetForegroundWindow() == window;
    }

    class ForegroundKeeper : public QTimer
    {
    public:
        explicit ForegroundKeeper(QDialog* dialog)
            : QTimer(dialog)
            , m_window(reinterpret_cast<HWND>(dialog->winId()))
        {
            // Windows Hello comes next and only gets the keyboard focus if the calling window has the foreground
            connect(dialog, &QDialog::finished, this, [this] {
                if (m_previousWindow && IsWindow(m_previousWindow)) {
                    SetForegroundWindow(m_previousWindow);
                }
                stop();
                disconnect(sender(), nullptr, this, nullptr);
                deleteLater();
            });
            connect(this, &QTimer::timeout, this, &ForegroundKeeper::check);
            check();
            start(100ms);
        }

    private:
        // The security dialog of Windows can open after ours and would then cover it and receive the password.
        // Every window is only pushed back once, so that the user can still switch to it.
        void check()
        {
            const auto current = GetForegroundWindow();
            DWORD process = 0;
            GetWindowThreadProcessId(current, &process);
            const auto own = process == GetCurrentProcessId();
            if (current && current != m_window && !m_seen.contains(current) && (!own || !isActive())) {
                if (!own) {
                    m_previousWindow = current;
                }
                if (takeForeground(m_window, current)) {
                    m_seen.insert(current);
                }
            }
            if (m_deadline.hasExpired()) {
                stop();
            }
        }

        HWND m_window;
        HWND m_previousWindow = nullptr;
        QSet<HWND> m_seen;
        QDeadlineTimer m_deadline{10s};
    };
} // namespace

void raiseForegroundDialog(QDialog* dialog)
{
    // Some dialogs are used again
    for (auto* timer : dialog->findChildren<QTimer*>(Qt::FindDirectChildrenOnly)) {
        delete dynamic_cast<ForegroundKeeper*>(timer);
    }
    new ForegroundKeeper(dialog);
}
