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

#ifndef KEEPASSXC_SECURITYKEYDEVICE_H
#define KEEPASSXC_SECURITYKEYDEVICE_H

#include <QObject>
#include <QThread>

class CtapHid;
class UsbIpSecurityKey;

/**
 * A virtual USB security key that can be plugged in once and stays until this object is deleted.
 *
 * Runs in its own thread: Windows gives up if a key does not react for a second, and the user interface can be busy
 * for longer than that.
 */
class SecurityKeyDevice : public QObject
{
    Q_OBJECT

public:
    explicit SecurityKeyDevice(QObject* parent = nullptr);
    ~SecurityKeyDevice() override;

    bool isListening() const;
    bool isPluggedIn() const;
    quint16 port() const;
    QString busId() const;

public slots:
    void respond(quint64 id, const QByteArray& response);

signals:
    // CTAP2 messages, see CtapAuthenticator
    void requestReceived(quint64 id, const QByteArray& message);
    void requestCanceled();

private:
    QThread m_thread;
    // Lives in the thread, like the two objects below
    QObject m_context;
    CtapHid* m_hid = nullptr;
    UsbIpSecurityKey* m_usb = nullptr;
    quint16 m_port = 0;
    QString m_busId;

    Q_DISABLE_COPY(SecurityKeyDevice);
};

#endif // KEEPASSXC_SECURITYKEYDEVICE_H
