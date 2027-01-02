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

#ifndef KEEPASSXC_VIRTUALSECURITYKEY_H
#define KEEPASSXC_VIRTUALSECURITYKEY_H

#include "CtapAuthenticator.h"
#include "PasskeyConfirmation.h"
#include "SecurityKeyDevice.h"
#include "SecurityKeyPolicy.h"

#include <QDeadlineTimer>
#include <QPointer>
#include <QScopedPointer>
#include <QTimer>

class QProcess;

/**
 * Plugs in a virtual USB security key where the user wants it. Windows does not offer passkey providers in remote
 * sessions, but it accepts security keys. Needs the USB/IP driver from https://github.com/vadimgrn/usbip-win2. Windows only.
 */
class VirtualSecurityKey : public QObject, private PasskeyPrompt::Ui
{
    Q_OBJECT

public:
    explicit VirtualSecurityKey(PasskeyProviderHandler::Backend& backend, QObject* parent = nullptr);
    ~VirtualSecurityKey() override;

    void setPolicy(const SecurityKeyPolicy& policy);
    // The user has just proven to know the credentials of this database
    void databaseUnlocked(const QSharedPointer<Database>& db);
    void databaseLocked();

    static bool isDriverInstalled();

private:
    void update();
    bool isAllowed() const;
    void plugIn();
    void unplug();
    void ask(const PasskeyPrompt& prompt, std::function<void(int)> done) override;
    void cancel() override;

    PasskeyConfirmation m_confirmation;
    CtapAuthenticator m_authenticator;
    QScopedPointer<SecurityKeyDevice> m_device;
    QTimer m_updateTimer;
    QDeadlineTimer m_retry;
    QPointer<QProcess> m_process;
    SecurityKeyPolicy m_policy;

    Q_DISABLE_COPY(VirtualSecurityKey);
};

#endif // KEEPASSXC_VIRTUALSECURITYKEY_H
