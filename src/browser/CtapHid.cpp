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

#include "CtapHid.h"

#include "CtapAuthenticator.h"

#include <QtEndian>

namespace
{
    enum Command : quint8
    {
        Ping = 0x01,
        Init = 0x06,
        Cbor = 0x10,
        Cancel = 0x11,
        Keepalive = 0x3B,
        Error = 0x3F
    };

    enum ErrorCode : quint8
    {
        InvalidCommand = 0x01,
        InvalidLength = 0x03,
        InvalidSequence = 0x04,
        MessageTimeout = 0x05,
        ChannelBusy = 0x06,
        InvalidChannel = 0x0B
    };

    constexpr quint32 BROADCAST_CHANNEL = 0xFFFFFFFF;
    constexpr quint8 INITIAL_REPORT = 0x80;
    constexpr quint8 USER_PRESENCE_NEEDED = 0x02;
    constexpr quint8 CAPABILITY_CBOR = 0x04;
    constexpr quint8 CAPABILITY_NO_U2F = 0x08;
    constexpr quint8 PROTOCOL_VERSION = 2;
    constexpr int INITIAL_HEADER_BYTES = 7;
    constexpr int CONTINUATION_HEADER_BYTES = 5;
    constexpr int NONCE_BYTES = 8;
    constexpr int MAX_MESSAGE_BYTES = 7609;
    constexpr int RECEIVE_TIMEOUT_MS = 3000;
    constexpr int KEEPALIVE_MS = 100;

    template <typename T> QByteArray bigEndian(T value)
    {
        QByteArray bytes(sizeof(T), '\0');
        qToBigEndian<T>(value, bytes.data());
        return bytes;
    }
} // namespace

CtapHid::CtapHid(CtapAuthenticator& authenticator, QObject* parent)
    : QObject(parent)
    , m_authenticator(authenticator)
{
    m_receiveTimer.setSingleShot(true);
    m_receiveTimer.setInterval(RECEIVE_TIMEOUT_MS);
    connect(&m_receiveTimer, &QTimer::timeout, this, [this] {
        m_state = Idle;
        sendError(m_channel, MessageTimeout);
    });

    // Tells the computer that the user has not answered yet, otherwise it gives up
    m_keepaliveTimer.setInterval(KEEPALIVE_MS);
    connect(&m_keepaliveTimer, &QTimer::timeout, this, [this] {
        send(m_channel, Keepalive, QByteArray(1, static_cast<char>(USER_PRESENCE_NEEDED)));
    });

    connect(&m_authenticator, &CtapAuthenticator::finished, this, [this](const QByteArray& response) {
        if (m_state != Processing) {
            return;
        }
        m_keepaliveTimer.stop();
        m_state = Idle;
        send(m_channel, Cbor, response);
    });
}

void CtapHid::reset()
{
    const auto wasProcessing = m_state == Processing;
    m_state = Idle;
    m_receiveTimer.stop();
    m_keepaliveTimer.stop();
    m_nextChannel = 1;
    if (wasProcessing) {
        m_authenticator.cancel();
    }
}

void CtapHid::receiveReport(const QByteArray& report)
{
    if (report.size() != REPORT_BYTES) {
        return;
    }
    if (static_cast<quint8>(report[4]) & INITIAL_REPORT) {
        receiveInitialReport(report);
    } else {
        receiveContinuation(report);
    }
}

void CtapHid::receiveInitialReport(const QByteArray& report)
{
    const auto channel = qFromBigEndian<quint32>(report.constData());
    const auto command = static_cast<quint8>(static_cast<quint8>(report[4]) & ~INITIAL_REPORT);
    const auto length = qFromBigEndian<quint16>(report.constData() + 5);

    if (command == Init) {
        if (length != NONCE_BYTES) {
            sendError(channel, InvalidLength);
            return;
        }
        openChannel(channel, report.mid(INITIAL_HEADER_BYTES, NONCE_BYTES));
        return;
    }
    if (channel == 0 || channel >= m_nextChannel) {
        sendError(channel, InvalidChannel);
        return;
    }
    if (command == Cancel) {
        // Answered with the result of the canceled request
        if (m_state == Processing && channel == m_channel) {
            m_authenticator.cancel();
        }
        return;
    }
    if (m_state != Idle) {
        if (m_state == Receiving && channel == m_channel) {
            m_receiveTimer.stop();
            m_state = Idle;
            sendError(channel, InvalidSequence);
        } else {
            sendError(channel, ChannelBusy);
        }
        return;
    }
    if (length > MAX_MESSAGE_BYTES) {
        sendError(channel, InvalidLength);
        return;
    }

    m_channel = channel;
    m_command = command;
    m_length = length;
    m_sequence = 0;
    m_message = report.mid(INITIAL_HEADER_BYTES, length);
    m_state = Receiving;
    if (m_message.size() >= m_length) {
        execute();
    } else {
        m_receiveTimer.start();
    }
}

void CtapHid::receiveContinuation(const QByteArray& report)
{
    if (m_state != Receiving || qFromBigEndian<quint32>(report.constData()) != m_channel) {
        return;
    }
    if (static_cast<quint8>(report[4]) != m_sequence) {
        m_receiveTimer.stop();
        m_state = Idle;
        sendError(m_channel, InvalidSequence);
        return;
    }
    ++m_sequence;
    m_message.append(report.mid(CONTINUATION_HEADER_BYTES, m_length - m_message.size()));
    if (m_message.size() >= m_length) {
        execute();
    } else {
        m_receiveTimer.start();
    }
}

void CtapHid::openChannel(quint32 channel, const QByteArray& nonce)
{
    auto assigned = channel;
    if (channel == BROADCAST_CHANNEL) {
        assigned = m_nextChannel++;
    } else if (channel == 0 || channel >= m_nextChannel) {
        sendError(channel, InvalidChannel);
        return;
    } else if (channel == m_channel && m_state == Receiving) {
        // The computer starts over
        m_receiveTimer.stop();
        m_state = Idle;
    } else if (channel == m_channel && m_state == Processing) {
        m_keepaliveTimer.stop();
        m_state = Idle;
        m_authenticator.cancel();
    }

    auto response = nonce + bigEndian(assigned);
    response.append(static_cast<char>(PROTOCOL_VERSION));
    response.append(3, '\0'); // Device version
    response.append(static_cast<char>(CAPABILITY_CBOR | CAPABILITY_NO_U2F));
    send(channel, Init, response);
}

void CtapHid::execute()
{
    m_receiveTimer.stop();
    if (m_command == Ping) {
        m_state = Idle;
        send(m_channel, Ping, m_message);
        return;
    }
    if (m_command != Cbor || m_message.isEmpty()) {
        m_state = Idle;
        sendError(m_channel, m_command == Cbor ? InvalidLength : InvalidCommand);
        return;
    }
    m_state = Processing;
    m_keepaliveTimer.start();
    m_authenticator.request(m_message);
}

void CtapHid::send(quint32 channel, quint8 command, const QByteArray& payload)
{
    auto report = bigEndian(channel);
    report.append(static_cast<char>(command | INITIAL_REPORT));
    report.append(bigEndian(static_cast<quint16>(payload.size())));
    report.append(payload.left(REPORT_BYTES - INITIAL_HEADER_BYTES));
    auto sent = report.size() - INITIAL_HEADER_BYTES;
    emit reportReady(report.leftJustified(REPORT_BYTES, '\0'));

    for (quint8 sequence = 0; sent < payload.size(); ++sequence) {
        const auto part = payload.mid(sent, REPORT_BYTES - CONTINUATION_HEADER_BYTES);
        report = bigEndian(channel);
        report.append(static_cast<char>(sequence));
        report.append(part);
        sent += part.size();
        emit reportReady(report.leftJustified(REPORT_BYTES, '\0'));
    }
}

void CtapHid::sendError(quint32 channel, quint8 code)
{
    send(channel, Error, QByteArray(1, static_cast<char>(code)));
}
