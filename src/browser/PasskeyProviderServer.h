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

#ifndef KEEPASSXC_PASSKEYPROVIDERSERVER_H
#define KEEPASSXC_PASSKEYPROVIDERSERVER_H

#include "PasskeyAppRequests.h"

#include <QByteArray>
#include <QHash>
#include <QLocalServer>
#include <QSet>
#include <QTimer>

class QLocalSocket;

/**
 * Named pipe the KeePassPasskey app connects to. Windows only.
 * Messages are framed as [4 byte little endian length][UTF-8 JSON].
 */
class PasskeyProviderServer : public QObject
{
    Q_OBJECT

public:
    PasskeyProviderServer(PasskeyProviderHandler::Backend& backend, PasskeyPrompt::Ui& ui, QObject* parent = nullptr);
    ~PasskeyProviderServer() override;

    bool start();
    void stop();
    // Like stop, but first lets the app clear its list. Windows would keep offering passkeys that do not work anymore.
    void retire();

public slots:
    // Lets the app update the passkeys Windows offers for sign-in. Calls in quick succession are merged.
    void scheduleSync();

private slots:
    void clientConnected();

private:
    void readMessages(QLocalSocket* socket);
    void launchSync();

    PasskeyAppRequests m_requests;
    QLocalServer m_server;
    QTimer m_syncTimer;
    QTimer m_retireTimer;
    QHash<QLocalSocket*, QByteArray> m_buffers;
    // Clients whose request is not answered yet, usually because the user is being asked
    QSet<QLocalSocket*> m_waiting;

    Q_DISABLE_COPY(PasskeyProviderServer);
};

#endif // KEEPASSXC_PASSKEYPROVIDERSERVER_H
