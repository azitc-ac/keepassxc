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

#ifndef KEEPASSXC_PASSKEYPROVIDERHANDLER_H
#define KEEPASSXC_PASSKEYPROVIDERHANDLER_H

#include "PasskeyPrompt.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QSharedPointer>

class Database;
class Entry;
class Group;

/**
 * Answers the requests of a system passkey provider app (KeePassPasskey on Windows).
 * Knows nothing about the transport or the GUI, so it can be tested on every platform.
 *
 * Does not ask the user. Requests for a new passkey or a signature must be confirmed before, see PasskeyAppRequests
 * and CtapAuthenticator.
 */
class PasskeyProviderHandler
{
public:
    class Backend
    {
    public:
        virtual ~Backend() = default;
        // Unlocked databases only, the active one first
        virtual QList<QSharedPointer<Database>> openDatabases() = 0;
        // Returns true while the unlock dialog is open. A new dialog is only opened when show is set.
        virtual bool requestUnlock(bool show) = 0;
        // Must not return true before the database is on disk
        virtual bool saveDatabase(const QSharedPointer<Database>& db) = 0;
    };

    explicit PasskeyProviderHandler(Backend& backend);

    QJsonObject handle(const QJsonObject& request);

    // The passkeys that match, all of the relying party if none are listed
    QList<PasskeyPrompt::Account> accounts(const QString& rpId, const QJsonArray& allowed);
    // Where a make_credential request would save the passkey, or nothing if that is not open
    QSharedPointer<Database> targetDatabase(const QJsonObject& request) const;
    // The entry whose passkey a make_credential request would replace, or nothing if it adds a new entry
    Entry* replacedEntry(const QSharedPointer<Database>& db, const QJsonObject& request) const;
    // The entry because of which a make_credential request fails, the website asked not to add a second passkey
    Entry* excludedEntry(const QSharedPointer<Database>& db, const QJsonObject& request) const;
    static QString entryName(const Entry* entry);

    static QString databaseName(const QSharedPointer<Database>& db);

    static const QString PEER_VERSION;

private:
    QJsonObject ping() const;
    QJsonObject getCredentials(const QJsonObject& request) const;
    QJsonObject getDatabases() const;
    QJsonObject findMatchingEntries(const QJsonObject& request) const;
    QJsonObject makeCredential(const QJsonObject& request);
    QJsonObject getAssertion(const QJsonObject& request) const;
    QJsonObject getSettings() const;
    QJsonObject unlockDatabase(const QJsonObject& request);

    QList<Entry*> passkeyEntries(const QSharedPointer<Database>& db, const QString& rpId) const;
    static Group* passkeyGroup(const QSharedPointer<Database>& db);

    Backend& m_backend;

    Q_DISABLE_COPY(PasskeyProviderHandler);
};

#endif // KEEPASSXC_PASSKEYPROVIDERHANDLER_H
