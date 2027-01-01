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

#ifndef KEEPASSXC_USBIPSECURITYKEY_H
#define KEEPASSXC_USBIPSECURITYKEY_H

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QTcpServer>

#include <optional>

class QTcpSocket;

/**
 * Offers a USB security key over USB/IP on this computer. Carries HID reports, see CtapHid for their content.
 * Protocol: https://docs.kernel.org/usb/usbip_protocol.html
 *
 * Other users of this computer can reach the port as well. Only those who know the random bus ID can plug in the key,
 * and only once. To plug it in again, create a new one.
 */
class UsbIpSecurityKey : public QObject
{
    Q_OBJECT

public:
    explicit UsbIpSecurityKey(QObject* parent = nullptr);
    ~UsbIpSecurityKey() override;

    bool listen();
    // Unplugs the key
    void close();
    bool isListening() const;
    bool isPluggedIn() const;
    quint16 port() const;
    QString busId() const;

public slots:
    void sendReport(const QByteArray& report);

signals:
    void reportReceived(const QByteArray& report);
    void unplugged();

private:
    void clientConnected();
    void readImport(QTcpSocket* socket);
    void readCommands();
    void submit(const QByteArray& header, const QByteArray& data);
    void unlink(const QByteArray& header);
    void answerPendingReads();
    void reply(quint32 sequence, qint32 status, const QByteArray& data, int length);
    std::optional<QByteArray> control(const QByteArray& setup, const QByteArray& data);

    struct PendingRead
    {
        quint32 sequence;
        int length;
    };

    QTcpServer m_server;
    QString m_busId;
    QTcpSocket* m_socket = nullptr;
    QByteArray m_buffer;
    QList<PendingRead> m_pendingReads;
    QList<QByteArray> m_reports;

    Q_DISABLE_COPY(UsbIpSecurityKey);
};

#endif // KEEPASSXC_USBIPSECURITYKEY_H
