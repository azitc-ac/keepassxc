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

#include "PasskeyProviderServer.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QProcess>
#include <QtEndian>

#include <vector>

#undef NOMINMAX
#define NOMINMAX
#include <windows.h>

#include <appmodel.h>
#include <sddl.h>

namespace
{
    constexpr int LENGTH_BYTES = 4;
    constexpr quint32 MAX_MESSAGE_BYTES = 1024 * 1024;
    constexpr int CLIENT_TIMEOUT_MS = 10000;
    constexpr int SYNC_DELAY_MS = 1000;
    constexpr int RETIRE_MS = 15000;
    const QString PIPE_BASE_NAME = QStringLiteral("keepass-passkey-provider-");
    const QString APP_EXECUTABLE = QStringLiteral("KeePassPasskeyProvider/KeePassPasskeyProvider.exe");

    // Only an installed package signed by its publisher can run under these names
    const QStringList TRUSTED_PACKAGE_FAMILIES = {
        QStringLiteral("51133UweKgel.KeePassPasskey_2xyhjw5z6d8g4"), // Microsoft Store
        QStringLiteral("KeePassPasskeyProvider_rcm79ea08mqe4") // GitHub
    };

    QString currentUserSid()
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return {};
        }
        QString result;
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        std::vector<BYTE> buffer(size);
        LPWSTR sid = nullptr;
        if (size > 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size)
            && ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &sid)) {
            result = QString::fromWCharArray(sid);
            LocalFree(sid);
        }
        CloseHandle(token);
        return result;
    }

    bool isTrustedClient(QLocalSocket* socket)
    {
        ULONG pid = 0;
        const auto pipe = reinterpret_cast<HANDLE>(socket->socketDescriptor());
        if (!GetNamedPipeClientProcessId(pipe, &pid)) {
            return false;
        }
        const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process) {
            return false;
        }
        WCHAR family[PACKAGE_FAMILY_NAME_MAX_LENGTH + 1] = {};
        UINT32 length = PACKAGE_FAMILY_NAME_MAX_LENGTH + 1;
        const auto result = GetPackageFamilyName(process, &length, family);
        CloseHandle(process);
        return result == ERROR_SUCCESS
               && TRUSTED_PACKAGE_FAMILIES.contains(QString::fromWCharArray(family), Qt::CaseInsensitive);
    }

    QStringList installedApps()
    {
        QStringList apps;
        for (const auto& family : TRUSTED_PACKAGE_FAMILIES) {
            const auto familyName = family.toStdWString();
            UINT32 count = 0;
            UINT32 length = 0;
            if (GetPackagesByPackageFamily(familyName.c_str(), &count, nullptr, &length, nullptr)
                    != ERROR_INSUFFICIENT_BUFFER
                || count == 0) {
                continue;
            }
            std::vector<PWSTR> names(count);
            std::vector<WCHAR> buffer(length);
            if (GetPackagesByPackageFamily(familyName.c_str(), &count, names.data(), &length, buffer.data())
                != ERROR_SUCCESS) {
                continue;
            }
            for (UINT32 i = 0; i < count; ++i) {
                UINT32 pathLength = 0;
                if (GetPackagePathByFullName(names[i], &pathLength, nullptr) != ERROR_INSUFFICIENT_BUFFER) {
                    continue;
                }
                std::vector<WCHAR> path(pathLength);
                if (GetPackagePathByFullName(names[i], &pathLength, path.data()) == ERROR_SUCCESS) {
                    const QFileInfo app(QDir(QString::fromWCharArray(path.data())), APP_EXECUTABLE);
                    if (app.isFile()) {
                        apps << app.absoluteFilePath();
                    }
                }
            }
        }
        return apps;
    }
} // namespace

PasskeyProviderServer::PasskeyProviderServer(PasskeyProviderHandler::Backend& backend,
                                             PasskeyPrompt::Ui& ui,
                                             QObject* parent)
    : QObject(parent)
    , m_requests(backend, ui)
{
    // Restricts the pipe to the current user and makes this user its owner, which the app checks
    m_server.setSocketOptions(QLocalServer::UserAccessOption);
    connect(&m_server, &QLocalServer::newConnection, this, &PasskeyProviderServer::clientConnected);

    m_syncTimer.setSingleShot(true);
    m_syncTimer.setInterval(SYNC_DELAY_MS);
    connect(&m_syncTimer, &QTimer::timeout, this, &PasskeyProviderServer::launchSync);

    m_retireTimer.setSingleShot(true);
    m_retireTimer.setInterval(RETIRE_MS);
    connect(&m_retireTimer, &QTimer::timeout, this, &PasskeyProviderServer::stop);
}

PasskeyProviderServer::~PasskeyProviderServer()
{
    stop();
}

bool PasskeyProviderServer::start()
{
    m_retireTimer.stop();
    m_requests.setRetired(false);
    if (m_server.isListening()) {
        return true;
    }
    const auto sid = currentUserSid();
    if (sid.isEmpty()) {
        qWarning("Passkey provider: could not read the user SID");
        return false;
    }

    // Two servers on one name would share the requests, for example with KeePass and its plugin
    const auto pipeName = QString("\\\\.\\pipe\\") + PIPE_BASE_NAME + sid;
    if (WaitNamedPipeW(pipeName.toStdWString().c_str(), 1) || GetLastError() != ERROR_FILE_NOT_FOUND) {
        qWarning("Passkey provider: the pipe is already used by another program");
        return false;
    }
    if (!m_server.listen(pipeName)) {
        qWarning("Passkey provider: %s", qPrintable(m_server.errorString()));
        return false;
    }
    return true;
}

void PasskeyProviderServer::stop()
{
    m_syncTimer.stop();
    m_retireTimer.stop();
    m_server.close();
    const auto sockets = m_buffers.keys();
    m_buffers.clear();
    for (auto* socket : sockets) {
        socket->abort();
    }
}

void PasskeyProviderServer::retire()
{
    if (!m_server.isListening() || m_retireTimer.isActive()) {
        return;
    }
    m_syncTimer.stop();
    if (!m_waiting.isEmpty()) {
        m_requests.cancel();
    }
    m_requests.setRetired(true);
    m_retireTimer.start();
    launchSync();
}

void PasskeyProviderServer::clientConnected()
{
    while (auto* socket = m_server.nextPendingConnection()) {
        connect(socket, &QLocalSocket::disconnected, this, [this, socket] {
            m_buffers.remove(socket);
            if (m_waiting.remove(socket)) {
                m_requests.cancel();
            }
            socket->deleteLater();
        });
        if (!isTrustedClient(socket)) {
            qWarning("Passkey provider: rejected an unknown client");
            socket->abort();
            continue;
        }
        m_buffers.insert(socket, {});
        connect(socket, &QLocalSocket::readyRead, this, [this, socket] { readMessages(socket); });
        // The app opens one connection per request
        QTimer::singleShot(CLIENT_TIMEOUT_MS, socket, [this, socket] {
            // The user can take longer to answer
            if (!m_waiting.contains(socket)) {
                socket->disconnectFromServer();
            }
        });
        readMessages(socket);
    }
}

void PasskeyProviderServer::readMessages(QLocalSocket* socket)
{
    if (!m_buffers.contains(socket)) {
        return;
    }
    m_buffers[socket].append(socket->readAll());

    // Handling a request can run an event loop (save dialogs), so look the buffer up again every time
    while (m_buffers.contains(socket) && !m_waiting.contains(socket) && m_buffers[socket].size() >= LENGTH_BYTES) {
        auto& buffer = m_buffers[socket];
        const auto length = qFromLittleEndian<quint32>(buffer.constData());
        if (length == 0 || length > MAX_MESSAGE_BYTES) {
            socket->abort();
            return;
        }
        if (buffer.size() < static_cast<qsizetype>(LENGTH_BYTES + length)) {
            return;
        }
        const auto message = buffer.mid(LENGTH_BYTES, length);
        buffer.remove(0, LENGTH_BYTES + length);

        const auto request = QJsonDocument::fromJson(message).object();
        m_waiting.insert(socket);
        m_requests.handle(request, [this, socket](const QJsonObject& response) {
            m_waiting.remove(socket);
            // The client could be gone by now
            if (m_buffers.contains(socket)) {
                const auto json = QJsonDocument(response).toJson(QJsonDocument::Compact);
                QByteArray header(LENGTH_BYTES, '\0');
                qToLittleEndian<quint32>(static_cast<quint32>(json.size()), header.data());
                socket->write(header + json);
                socket->flush();
            }
        });
    }
}

void PasskeyProviderServer::scheduleSync()
{
    if (m_server.isListening()) {
        m_syncTimer.start();
    }
}

void PasskeyProviderServer::launchSync()
{
    for (const auto& app : installedApps()) {
        QProcess::startDetached(app, {"/synccredential"});
    }
}
