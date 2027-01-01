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

#include "UsbIpSecurityKey.h"

#include "CtapHid.h"

#include <QHostAddress>
#include <QRandomGenerator>
#include <QTcpSocket>
#include <QTimer>
#include <QtEndian>

namespace
{
    constexpr quint16 VERSION = 0x0111;
    constexpr quint16 REQUEST_IMPORT = 0x8003;
    constexpr quint16 REPLY_IMPORT = 0x0003;
    constexpr quint32 COMMAND_SUBMIT = 1;
    constexpr quint32 COMMAND_UNLINK = 2;
    constexpr quint32 REPLY_SUBMIT = 3;
    constexpr quint32 REPLY_UNLINK = 4;
    constexpr quint32 DIRECTION_IN = 1;
    constexpr qint32 ERROR_STALL = -32;
    constexpr qint32 ERROR_UNLINKED = -104;

    constexpr int OPERATION_BYTES = 8;
    constexpr int PATH_BYTES = 256;
    constexpr int BUS_ID_BYTES = 32;
    constexpr int HEADER_BYTES = 48;
    constexpr int PADDING_AFTER_STATUS = 24;
    constexpr int MAX_TRANSFER_BYTES = 4096;
    constexpr int IMPORT_TIMEOUT_MS = 5000;

    constexpr quint32 SPEED_FULL = 2;
    constexpr quint16 VENDOR_ID = 0x1209; // pid.codes, product 1 is reserved for prototypes
    constexpr quint16 PRODUCT_ID = 0x0001;
    constexpr quint32 BUS_NUMBER = 1;
    constexpr quint32 DEVICE_NUMBER = 1;

    // One FIDO usage page with a 64 byte input and output report
    const QByteArray REPORT_DESCRIPTOR = QByteArray::fromHex("06d0f10901a1010920150026ff007508954081020921150026ff0075089540"
                                                             "9102c0");

    template <typename T> void append(QByteArray& bytes, T value)
    {
        const auto size = bytes.size();
        bytes.resize(size + static_cast<int>(sizeof(T)));
        qToBigEndian<T>(value, bytes.data() + size);
    }

    template <typename T> T read(const QByteArray& bytes, int offset)
    {
        return qFromBigEndian<T>(bytes.constData() + offset);
    }

    QByteArray hidDescriptor()
    {
        auto descriptor = QByteArray::fromHex("092111010001220000");
        descriptor[7] = static_cast<char>(REPORT_DESCRIPTOR.size());
        return descriptor;
    }

    QByteArray deviceDescriptor()
    {
        auto descriptor = QByteArray::fromHex("120100020000004000000000000101020001");
        qToLittleEndian<quint16>(VENDOR_ID, descriptor.data() + 8);
        qToLittleEndian<quint16>(PRODUCT_ID, descriptor.data() + 10);
        return descriptor;
    }

    QByteArray configurationDescriptor()
    {
        auto descriptor = QByteArray::fromHex("090200000101008000"); // Configuration
        descriptor += QByteArray::fromHex("090400000203000000"); // HID interface with two endpoints
        descriptor += hidDescriptor();
        descriptor += QByteArray::fromHex("07058103400005"); // Endpoint 1 in, interrupt, 64 bytes
        descriptor += QByteArray::fromHex("07050103400005"); // Endpoint 1 out
        qToLittleEndian<quint16>(static_cast<quint16>(descriptor.size()), descriptor.data() + 2);
        return descriptor;
    }

    std::optional<QByteArray> stringDescriptor(int index)
    {
        QByteArray content;
        if (index == 0) {
            content = QByteArray::fromHex("0904"); // English
        } else if (index == 1 || index == 2) {
            const auto text = index == 1 ? QStringLiteral("KeePassXC") : QStringLiteral("KeePassXC Passkeys");
            for (const auto& character : text) {
                content.append(static_cast<char>(character.unicode() & 0xFF));
                content.append(static_cast<char>(character.unicode() >> 8));
            }
        } else {
            return std::nullopt;
        }
        QByteArray descriptor;
        descriptor.append(static_cast<char>(content.size() + 2));
        descriptor.append('\x03');
        return descriptor + content;
    }
} // namespace

UsbIpSecurityKey::UsbIpSecurityKey(QObject* parent)
    : QObject(parent)
{
    connect(&m_server, &QTcpServer::newConnection, this, &UsbIpSecurityKey::clientConnected);
}

UsbIpSecurityKey::~UsbIpSecurityKey()
{
    blockSignals(true);
    close();
}

bool UsbIpSecurityKey::listen()
{
    if (m_server.isListening()) {
        return true;
    }
    QByteArray secret(BUS_ID_BYTES / 2 - 1, '\0');
    for (auto& byte : secret) {
        byte = static_cast<char>(QRandomGenerator::system()->bounded(256));
    }
    m_busId = QString::fromLatin1(secret.toHex());
    return m_server.listen(QHostAddress::LocalHost);
}

void UsbIpSecurityKey::close()
{
    m_server.close();
    if (m_socket) {
        m_socket->abort();
    }
}

bool UsbIpSecurityKey::isListening() const
{
    return m_server.isListening();
}

bool UsbIpSecurityKey::isPluggedIn() const
{
    return m_socket;
}

quint16 UsbIpSecurityKey::port() const
{
    return m_server.serverPort();
}

QString UsbIpSecurityKey::busId() const
{
    return m_busId;
}

void UsbIpSecurityKey::clientConnected()
{
    while (auto* socket = m_server.nextPendingConnection()) {
        socket->setSocketOption(QAbstractSocket::LowDelayOption, 1);
        connect(socket, &QTcpSocket::disconnected, this, [this, socket] {
            socket->deleteLater();
            if (socket == m_socket) {
                m_socket = nullptr;
                m_buffer.clear();
                m_pendingReads.clear();
                m_reports.clear();
                emit unplugged();
            }
        });
        connect(socket, &QTcpSocket::readyRead, this, [this, socket] {
            if (socket == m_socket) {
                readCommands();
            } else {
                readImport(socket);
            }
        });
        QTimer::singleShot(IMPORT_TIMEOUT_MS, socket, [this, socket] {
            if (socket != m_socket) {
                socket->abort();
            }
        });
        readImport(socket);
    }
}

void UsbIpSecurityKey::readImport(QTcpSocket* socket)
{
    if (socket->bytesAvailable() < OPERATION_BYTES + BUS_ID_BYTES) {
        return;
    }
    const auto request = socket->read(OPERATION_BYTES + BUS_ID_BYTES);
    const auto busId = m_busId.toLatin1().leftJustified(BUS_ID_BYTES, '\0');
    if (read<quint16>(request, 2) != REQUEST_IMPORT || request.mid(OPERATION_BYTES) != busId
        || !m_server.isListening()) {
        qWarning("Virtual security key: rejected an unknown client");
        socket->abort();
        return;
    }
    m_socket = socket;
    // Everybody on this computer can read the bus ID from the driver now, so it is only valid once
    m_server.close();

    QByteArray response;
    append<quint16>(response, VERSION);
    append<quint16>(response, REPLY_IMPORT);
    append<quint32>(response, 0);
    response += QByteArray("/keepassxc").leftJustified(PATH_BYTES, '\0');
    response += busId;
    append<quint32>(response, BUS_NUMBER);
    append<quint32>(response, DEVICE_NUMBER);
    append<quint32>(response, SPEED_FULL);
    append<quint16>(response, VENDOR_ID);
    append<quint16>(response, PRODUCT_ID);
    append<quint16>(response, 0x0100);
    // Class, subclass and protocol of the interface, active configuration, configurations, interfaces
    response += QByteArray::fromHex("000000000101");
    m_socket->write(response);
    readCommands();
}

void UsbIpSecurityKey::readCommands()
{
    m_buffer += m_socket->readAll();
    // Handling a report can run an event loop, which can also unplug the key
    while (m_socket && m_buffer.size() >= HEADER_BYTES) {
        const auto header = m_buffer.left(HEADER_BYTES);
        const auto command = read<quint32>(header, 0);
        if (command == COMMAND_UNLINK) {
            m_buffer.remove(0, HEADER_BYTES);
            unlink(header);
            continue;
        }
        const auto length = read<qint32>(header, 24);
        if (command != COMMAND_SUBMIT || length < 0 || length > MAX_TRANSFER_BYTES) {
            qWarning("Virtual security key: invalid USB/IP command");
            m_socket->abort();
            return;
        }
        const auto dataLength = read<quint32>(header, 12) == DIRECTION_IN ? 0 : length;
        if (m_buffer.size() < HEADER_BYTES + dataLength) {
            return;
        }
        const auto data = m_buffer.mid(HEADER_BYTES, dataLength);
        m_buffer.remove(0, HEADER_BYTES + dataLength);
        submit(header, data);
    }
}

void UsbIpSecurityKey::submit(const QByteArray& header, const QByteArray& data)
{
    const auto sequence = read<quint32>(header, 4);
    const auto in = read<quint32>(header, 12) == DIRECTION_IN;
    const auto endpoint = read<quint32>(header, 16);
    const auto length = read<qint32>(header, 24);

    if (endpoint == 0) {
        const auto answer = control(header.mid(40, 8), data);
        const auto content = answer.value_or(QByteArray()).left(length);
        reply(sequence, answer ? 0 : ERROR_STALL, in ? content : QByteArray(), in ? content.size() : data.size());
    } else if (in) {
        // Stays open until there is something to report
        m_pendingReads.append({sequence, length});
        answerPendingReads();
    } else {
        reply(sequence, 0, {}, data.size());
        emit reportReceived(data);
    }
}

void UsbIpSecurityKey::unlink(const QByteArray& header)
{
    const auto target = read<quint32>(header, 20);
    const auto removed = m_pendingReads.removeIf([&](const PendingRead& item) { return item.sequence == target; });

    QByteArray response;
    append<quint32>(response, REPLY_UNLINK);
    append<quint32>(response, read<quint32>(header, 4));
    response.append(12, '\0');
    append<qint32>(response, removed > 0 ? ERROR_UNLINKED : 0);
    response.append(PADDING_AFTER_STATUS, '\0');
    m_socket->write(response);
}

void UsbIpSecurityKey::sendReport(const QByteArray& report)
{
    if (m_socket) {
        m_reports.append(report);
        answerPendingReads();
    }
}

void UsbIpSecurityKey::answerPendingReads()
{
    while (!m_pendingReads.isEmpty() && !m_reports.isEmpty()) {
        const auto request = m_pendingReads.takeFirst();
        const auto report = m_reports.takeFirst().left(request.length);
        reply(request.sequence, 0, report, report.size());
    }
}

void UsbIpSecurityKey::reply(quint32 sequence, qint32 status, const QByteArray& data, int length)
{
    if (!m_socket) {
        return;
    }
    QByteArray response;
    append<quint32>(response, REPLY_SUBMIT);
    append<quint32>(response, sequence);
    response.append(12, '\0');
    append<qint32>(response, status);
    append<qint32>(response, length);
    response.append(HEADER_BYTES - response.size(), '\0');
    m_socket->write(response + data);
}

// Returns nothing for requests the device does not support
std::optional<QByteArray> UsbIpSecurityKey::control(const QByteArray& setup, const QByteArray& data)
{
    const auto type = static_cast<quint8>(setup[0]);
    const auto request = static_cast<quint8>(setup[1]);
    const auto index = static_cast<quint8>(setup[2]);
    const auto descriptor = static_cast<quint8>(setup[3]);

    switch (type << 8 | request) {
    case 0x8006: // Get descriptor
        if (descriptor == 1) {
            return deviceDescriptor();
        }
        if (descriptor == 2) {
            return configurationDescriptor();
        }
        return descriptor == 3 ? stringDescriptor(index) : std::nullopt;
    case 0x8106: // Get descriptor of the interface
        if (descriptor == 0x21) {
            return hidDescriptor();
        }
        return descriptor == 0x22 ? std::optional(REPORT_DESCRIPTOR) : std::nullopt;
    case 0x8000: // Get status
    case 0x8100:
    case 0x8200:
        return QByteArray(2, '\0');
    case 0x8008: // Get configuration
        return QByteArray(1, '\x01');
    case 0x8101 + 9: // Get interface
        return QByteArray(1, '\0');
    case 0x0009: // Set configuration
    case 0x010B: // Set interface
    case 0x0201: // Clear feature of an endpoint
    case 0x210A: // Set idle
    case 0x210B: // Set protocol
        return QByteArray();
    case 0x2109: // Set report
        emit reportReceived(data);
        return QByteArray();
    default:
        return std::nullopt;
    }
}
