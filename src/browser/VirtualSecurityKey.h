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
#include "SecurityKeyDevice.h"

#include <QDeadlineTimer>
#include <QHash>
#include <QPointer>
#include <QScopedPointer>
#include <QTimer>

class QDialog;
class QProcess;

/**
 * Plugs in a virtual USB security key while this is a remote session. Windows does not offer passkey providers there,
 * but it accepts security keys. Needs the USB/IP driver from https://github.com/vadimgrn/usbip-win2. Windows only.
 */
class VirtualSecurityKey : public QObject, private CtapAuthenticator::Ui
{
    Q_OBJECT

public:
    explicit VirtualSecurityKey(PasskeyProviderHandler::Backend& backend, QObject* parent = nullptr);
    ~VirtualSecurityKey() override;

    // Other users of a shared computer can send requests to the key, so it is not plugged in there by default
    void setEnabled(bool enabled, bool sharedComputer = false);
    // The user has just proven to know the credentials of this database
    void databaseUnlocked(const QSharedPointer<Database>& db);

    static bool isDriverInstalled();

private:
    void update();
    bool isAllowed() const;
    void plugIn();
    void unplug();
    void ask(const CtapAuthenticator::Prompt& prompt, std::function<void(int)> done) override;
    void cancel() override;
    bool needsPassword(const CtapAuthenticator::Prompt& prompt, const QString& databaseId);
    bool checkPassword(const QString& databaseId, const QString& password);
    QSharedPointer<Database> findDatabase(const QString& databaseId);

    PasskeyProviderHandler::Backend& m_backend;
    CtapAuthenticator m_authenticator;
    QScopedPointer<SecurityKeyDevice> m_device;
    QTimer m_updateTimer;
    QDeadlineTimer m_retry;
    QDeadlineTimer m_tooEarly;
    QPointer<QProcess> m_process;
    QPointer<QDialog> m_dialog;
    QHash<QString, QDeadlineTimer> m_verified;
    bool m_enabled = false;
    bool m_sharedComputer = false;

    Q_DISABLE_COPY(VirtualSecurityKey);
};

#endif // KEEPASSXC_VIRTUALSECURITYKEY_H
