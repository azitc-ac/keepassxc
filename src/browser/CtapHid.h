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

#ifndef KEEPASSXC_CTAPHID_H
#define KEEPASSXC_CTAPHID_H

#include <QByteArray>
#include <QObject>
#include <QTimer>

/**
 * Splits CTAP2 messages into the 64 byte HID reports of a USB security key and joins them again.
 * See section 8.1 of the CTAP 2.0 specification.
 */
class CtapHid : public QObject
{
    Q_OBJECT

public:
    static constexpr int REPORT_BYTES = 64;

    explicit CtapHid(QObject* parent = nullptr);

public slots:
    void receiveReport(const QByteArray& report);
    // The device was unplugged
    void reset();
    // Ignored if the request was canceled in the meantime
    void respond(quint64 id, const QByteArray& response);

signals:
    void reportReady(const QByteArray& report);
    void requestReceived(quint64 id, const QByteArray& message);
    void requestCanceled();

private:
    enum State
    {
        Idle,
        Receiving,
        Processing
    };

    void receiveInitialReport(const QByteArray& report);
    void receiveContinuation(const QByteArray& report);
    void openChannel(quint32 channel, const QByteArray& nonce);
    void execute();
    void send(quint32 channel, quint8 command, const QByteArray& payload);
    void sendError(quint32 channel, quint8 code);

    QTimer m_receiveTimer;
    QTimer m_keepaliveTimer;
    State m_state = Idle;
    quint64 m_requestId = 0;
    quint32 m_nextChannel = 1;
    quint32 m_channel = 0;
    quint8 m_command = 0;
    quint8 m_sequence = 0;
    int m_length = 0;
    QByteArray m_message;

    Q_DISABLE_COPY(CtapHid);
};

#endif // KEEPASSXC_CTAPHID_H
