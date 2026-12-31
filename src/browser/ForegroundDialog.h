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

#ifndef KEEPASSXC_FOREGROUNDDIALOG_H
#define KEEPASSXC_FOREGROUNDDIALOG_H

class QDialog;
class QWidget;

// Brings a visible window to the front and gives it the keyboard focus, even from the background. Windows only.
void raiseForegroundWindow(QWidget* widget);

/**
 * Brings a visible dialog in front of the browser that asked for a passkey and gives it the keyboard focus.
 * The browser gets the focus back when the dialog is closed. Windows only.
 */
void raiseForegroundDialog(QDialog* dialog);

#endif // KEEPASSXC_FOREGROUNDDIALOG_H
