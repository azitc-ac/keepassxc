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

#include <QDialog>

#include <future>
#include <thread>

#undef NOMINMAX
#define NOMINMAX
#include <windows.h>

// Windows keeps a background process from taking the foreground. A window that is restored right after it was
// minimized gets it anyway, if it is the active window of its thread. This needs a separate thread with an invisible
// window, as minimizing our own windows could hide them in the system tray or lock the databases.
void raiseForegroundWindow(QWidget* widget)
{
    std::promise<void> ready;
    std::promise<void> done;
    std::thread helper([&ready, finished = done.get_future()] {
        const auto window = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW,
                                            L"STATIC",
                                            L"KeePassXC",
                                            WS_POPUP,
                                            0,
                                            0,
                                            1,
                                            1,
                                            nullptr,
                                            nullptr,
                                            nullptr,
                                            nullptr);
        SetLayeredWindowAttributes(window, 0, 0, LWA_ALPHA);
        ShowWindow(window, SW_SHOW);
        ShowWindow(window, SW_MINIMIZE);
        ShowWindow(window, SW_RESTORE);
        ready.set_value();
        finished.wait();
        DestroyWindow(window);
    });
    ready.get_future().wait();

    // Now this process has the foreground and can pass it on
    const auto window = reinterpret_cast<HWND>(widget->winId());
    SetForegroundWindow(window);
    // The call above gives the window the keyboard focus, but can leave it below the browser window
    constexpr UINT flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
    SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, flags);
    // The window of the KeePassPasskey app always stays on top and would hide a prompt that does not
    if (!widget->windowFlags().testFlag(Qt::WindowStaysOnTopHint)) {
        SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
    }
    done.set_value();
    helper.join();
}

void raiseForegroundDialog(QDialog* dialog)
{
    const auto previousWindow = GetForegroundWindow();
    const auto previousThread = GetWindowThreadProcessId(previousWindow, nullptr);
    raiseForegroundWindow(dialog);

    // Windows Hello comes next and only gets the keyboard focus if the calling window has the foreground
    if (previousWindow && previousThread != GetCurrentThreadId()) {
        QObject::connect(
            dialog,
            &QDialog::finished,
            dialog,
            [previousWindow] {
                if (IsWindow(previousWindow)) {
                    SetForegroundWindow(previousWindow);
                }
            },
            Qt::SingleShotConnection);
    }
}
