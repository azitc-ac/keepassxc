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

#undef NOMINMAX
#define NOMINMAX
#include <windows.h>

// Windows keeps a background process from taking the foreground, unless it shares the input queue of
// the window that has it. Without this the dialog stays hidden behind the browser.
void raiseForegroundWindow(QWidget* widget)
{
    const auto ownThread = GetCurrentThreadId();
    const auto foregroundThread = GetWindowThreadProcessId(GetForegroundWindow(), nullptr);
    const auto attached = foregroundThread != 0 && foregroundThread != ownThread
                          && AttachThreadInput(foregroundThread, ownThread, TRUE);
    const auto window = reinterpret_cast<HWND>(widget->winId());
    SetForegroundWindow(window);
    // The call above gives the dialog the keyboard focus, but can leave it below the browser window
    constexpr UINT flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
    SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, flags);
    SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
    if (attached) {
        AttachThreadInput(foregroundThread, ownThread, FALSE);
    }
    // The security dialog of Windows does not share its input queue, but a restored window can replace it.
    // Otherwise it would receive the password that the user types.
    if (GetForegroundWindow() != window) {
        ShowWindow(window, SW_MINIMIZE);
        ShowWindow(window, SW_RESTORE);
        SetForegroundWindow(window);
    }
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
