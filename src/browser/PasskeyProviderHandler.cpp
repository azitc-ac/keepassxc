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

#include "PasskeyProviderHandler.h"

#include "BrowserPasskeys.h"
#include "PasskeyUtils.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Tools.h"

#include <QFileInfo>
#include <QJsonArray>
#include <QPointer>
#include <QUrl>
#include <QUuid>

namespace
{
    constexpr int PASSKEY_ICON = 13;
    constexpr int CLIENT_DATA_HASH_BYTES = 32;
    const QString PASSKEYS_GROUP_NAME = QStringLiteral("KeePassXC-Browser Passkeys");

    QJsonObject errorResponse(const QString& type, const QString& code, const QString& message)
    {
        return {{"type", type}, {"errorCode", code}, {"errorMessage", message}};
    }

    QStringList toStringList(const QJsonValue& value)
    {
        QStringList list;
        for (const auto& item : value.toArray()) {
            list << item.toString();
        }
        return list;
    }

    QString databaseId(const QSharedPointer<Database>& db)
    {
        return db->rootGroup()->uuidToHex();
    }

    bool isUsable(const Entry* entry)
    {
        return !entry->isRecycled() && entry->group() && entry->group()->resolveSearchingEnabled();
    }

    bool isSameOrSubdomain(const QString& host, const QString& domain)
    {
        return host.compare(domain, Qt::CaseInsensitive) == 0 || host.endsWith("." + domain, Qt::CaseInsensitive);
    }

    // The entry's host is the relying party, a subdomain of it or a parent domain (never a bare TLD)
    bool urlMatchesRpId(const QString& url, const QString& rpId)
    {
        const auto host = QUrl::fromUserInput(url).host();
        if (host.isEmpty()) {
            return false;
        }
        return isSameOrSubdomain(host, rpId) || (host.contains('.') && isSameOrSubdomain(rpId, host));
    }

    // Websites choose these texts. In the normal fields of an entry, placeholders like {REF:P@I:...} would be replaced.
    QString withoutPlaceholders(QString text)
    {
        return text.replace('{', '(').replace('}', ')');
    }

    // Accepts both alphabets, with and without padding
    QByteArray fromBase64(QString text)
    {
        return QByteArray::fromBase64(text.replace('+', '-').replace('/', '_').toLatin1(), QByteArray::Base64UrlEncoding);
    }

    bool readFlag(const Entry* entry, const QString& key)
    {
        return !entry->attributes()->hasKey(key) || entry->attributes()->value(key) != QStringLiteral("0");
    }
} // namespace

// Oldest KeePassPasskey plugin version whose messages this class implements, except for PRF
const QString PasskeyProviderHandler::PEER_VERSION = QStringLiteral("2.1.0");

PasskeyProviderHandler::PasskeyProviderHandler(Backend& backend)
    : m_backend(backend)
{
}

QString PasskeyProviderHandler::databaseName(const QSharedPointer<Database>& db)
{
    const auto name = db->metadata()->name();
    return name.isEmpty() ? QFileInfo(db->filePath()).completeBaseName() : name;
}

QJsonObject PasskeyProviderHandler::handle(const QJsonObject& request)
{
    const auto type = request["type"].toString();
    if (type == "ping") {
        return ping();
    }
    if (type == "get_settings") {
        return getSettings();
    }
    if (type == "save_settings") {
        return errorResponse(type, "internal_error", "Settings are managed by KeePassXC");
    }
    if (type == "get_databases") {
        return getDatabases();
    }
    if (type == "unlock_database") {
        return unlockDatabase(request);
    }

    const bool known = type == "get_credentials" || type == "find_matching_entries" || type == "make_credential"
                       || type == "get_assertion";
    if (!known) {
        return errorResponse(type, "internal_error", "Unknown request type");
    }
    if (m_backend.openDatabases().isEmpty()) {
        return errorResponse(type, "db_locked", "No database open");
    }
    if (type == "get_credentials") {
        return getCredentials(request);
    }
    if (request["rpId"].toString().isEmpty()) {
        return errorResponse(type, "internal_error", "rpId is required");
    }
    if (type == "find_matching_entries") {
        return findMatchingEntries(request);
    }
    return type == "make_credential" ? makeCredential(request) : getAssertion(request);
}

QJsonObject PasskeyProviderHandler::ping() const
{
    return {{"type", "ping"},
            {"status", m_backend.openDatabases().isEmpty() ? "no_database" : "ready"},
            {"protocolVersion", 1},
            {"version", PEER_VERSION}};
}

// Missing settings keep the app's defaults
QJsonObject PasskeyProviderHandler::getSettings() const
{
    QJsonArray algorithms;
    for (const auto& name : {"ES256", "EdDSA", "RS256"}) {
        algorithms.append(QJsonObject{{"algorithm", name}, {"enabled", true}});
    }
    const QJsonObject settings{{"registrationVerification", "Both"},
                               // KeePassXC asks for the confirmation itself
                               {"signInVerification", "WindowsHello"},
                               {"algorithmPreferences", algorithms},
                               {"createPrfSecret", false},
                               {"checkForPluginUpdates", false}};
    return {{"type", "get_settings"}, {"settings", settings}, {"settingsEnforced", true}};
}

QJsonObject PasskeyProviderHandler::unlockDatabase(const QJsonObject& request)
{
    auto unlocked = !m_backend.openDatabases().isEmpty();
    // Busy makes the app ask again, so the event loop is never blocked while the dialog is open
    const auto busy = !unlocked && m_backend.requestUnlock(request["bringToFront"].toBool());
    return {{"type", "unlock_database"}, {"unlocked", unlocked}, {"busy", busy}};
}

QJsonObject PasskeyProviderHandler::getDatabases() const
{
    QJsonArray databases;
    for (const auto& db : m_backend.openDatabases()) {
        databases.append(QJsonObject{{"id", databaseId(db)}, {"name", databaseName(db)}});
    }
    return {{"type", "get_databases"}, {"databases", databases}};
}

QJsonObject PasskeyProviderHandler::getCredentials(const QJsonObject& request) const
{
    const auto rpId = request["rpId"].toString();
    const auto allowed = toStringList(request["allowCredentials"]);
    const auto databases = m_backend.openDatabases();

    QJsonArray credentials;
    for (const auto& db : databases) {
        for (const auto* entry : passkeyEntries(db, rpId)) {
            const auto credentialId = passkeyUtils()->getCredentialIdFromEntry(entry);
            if (!allowed.isEmpty() && !allowed.contains(credentialId)) {
                continue;
            }
            QJsonObject credential{
                {"credentialId", credentialId},
                {"rpId", entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY)},
                {"userHandle", entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USER_HANDLE)},
                {"userName", passkeyUtils()->getUsernameFromEntry(entry)},
                {"title", entry->title()}};
            const auto includeDatabase = request["includeDatabase"].toBool();
            if (includeDatabase || databases.size() > 1) {
                credential["databaseName"] = databaseName(db);
            }
            if (includeDatabase) {
                credential["databaseId"] = databaseId(db);
            }
            credentials.append(credential);
        }
    }
    return {{"type", "get_credentials"}, {"credentials", credentials}};
}

QJsonObject PasskeyProviderHandler::findMatchingEntries(const QJsonObject& request) const
{
    const auto rpId = request["rpId"].toString();
    QJsonArray entries;
    for (const auto& db : m_backend.openDatabases()) {
        for (const auto* entry : db->rootGroup()->entriesRecursive()) {
            if (!isUsable(entry)) {
                continue;
            }
            const auto sameRp = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY)
                                    .compare(rpId, Qt::CaseInsensitive)
                                == 0;
            if (!sameRp && !urlMatchesRpId(entry->url(), rpId)) {
                continue;
            }
            entries.append(QJsonObject{{"entryUuid", entry->uuidToHex()},
                                       {"databaseId", databaseId(db)},
                                       {"databaseName", databaseName(db)},
                                       {"title", entry->title()},
                                       {"hasPasskey", entry->hasPasskey()},
                                       {"isSelected", false},
                                       {"userName", entry->username()}});
        }
    }
    return {{"type", "find_matching_entries"}, {"entries", entries}};
}

QJsonObject PasskeyProviderHandler::makeCredential(const QJsonObject& request)
{
    const auto type = QStringLiteral("make_credential");
    const auto rpId = request["rpId"].toString();
    const auto targetEntry = request["targetEntry"].toObject();
    const auto db = targetDatabase(request);
    if (!db) {
        return errorResponse(type, "db_locked", "The selected database is not open");
    }

    QPointer<Entry> entry = replacedEntry(db, request);
    if (!targetEntry.isEmpty() && !entry) {
        return errorResponse(type, "not_found", "The selected entry does not exist");
    }

    if (excludedEntry(db, request)) {
        return errorResponse(type, "duplicate", "Credential already exists for this relying party");
    }

    // An empty list means ES256 and RS256, see https://w3c.github.io/webauthn/#sctn-createCredential
    auto requested = request["pubKeyCredParams"].toArray();
    if (requested.isEmpty()) {
        requested = {WebAuthnAlgorithms::ES256, WebAuthnAlgorithms::RS256};
    }
    // Same order as in getSettings(), the app shows the result to the user
    int algorithm = 0;
    for (const int supported : {WebAuthnAlgorithms::ES256, WebAuthnAlgorithms::EDDSA, WebAuthnAlgorithms::RS256}) {
        if (requested.contains(supported)) {
            algorithm = supported;
            break;
        }
    }
    if (algorithm == 0) {
        return errorResponse(type, "unsupported_algorithm", "No supported algorithm in pubKeyCredParams");
    }

    const auto key = browserPasskeys()->createProviderKey(algorithm);
    if (key.credentialId.isEmpty()) {
        return errorResponse(type, "internal_error", "Could not create the key");
    }

    const auto userName = request["userName"].toString();
    const auto rpName = request["rpName"].toString();
    const bool isNew = !entry;
    if (isNew) {
        entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setGroup(passkeyGroup(db));
        entry->setTitle(withoutPlaceholders(QObject::tr("%1 (Passkey)").arg(rpName.isEmpty() ? rpId : rpName)));
        entry->setUsername(withoutPlaceholders(userName));
        entry->setUrl(withoutPlaceholders("https://" + rpId));
        entry->setIcon(PASSKEY_ICON);
    }

    const QScopedPointer<Entry> previous(isNew ? nullptr : entry->clone(Entry::CloneNoFlags));

    // The previous state, including a replaced passkey, stays in the history of the entry
    entry->beginUpdate();
    entry->removePasskey();
    auto* attributes = entry->attributes();
    attributes->set(EntryAttributes::KPEX_PASSKEY_USERNAME, userName);
    attributes->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, key.credentialId, true);
    attributes->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, QString::fromUtf8(key.privateKeyPem), true);
    attributes->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, rpId);
    attributes->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE, request["userId"].toString(), true);
    attributes->set(EntryAttributes::KPEX_PASSKEY_FLAG_BE, "1");
    attributes->set(EntryAttributes::KPEX_PASSKEY_FLAG_BS, "1");
    entry->addTag(QObject::tr("Passkey"));
    entry->endUpdate();
    if (isNew) {
        entry->removeHistoryItems(entry->historyItems());
    }

    // The website must not register a passkey that a crash could still lose
    if (!m_backend.saveDatabase(db)) {
        // Saving can show a dialog, the entry could have been deleted meanwhile
        if (entry && isNew) {
            delete entry.data();
        } else if (entry) {
            entry->copyDataFrom(previous.data());
            if (!entry->historyItems().isEmpty()) {
                entry->removeHistoryItems({entry->historyItems().last()});
            }
        }
        return errorResponse(type, "internal_error", "The database could not be saved");
    }

    return {{"type", type},
            {"credentialId", key.credentialId},
            {"coseKey",
             QString::fromLatin1(
                 key.coseKey.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))},
            {"backupEligible", true},
            {"backupState", true},
            {"prfEnabled", false}};
}

QJsonObject PasskeyProviderHandler::getAssertion(const QJsonObject& request) const
{
    const auto type = QStringLiteral("get_assertion");
    const auto rpId = request["rpId"].toString();
    const auto allowed = toStringList(request["allowCredentials"]);
    const auto clientDataHash = QByteArray::fromBase64(request["clientDataHash"].toString().toLatin1());
    if (clientDataHash.size() != CLIENT_DATA_HASH_BYTES) {
        return errorResponse(type, "internal_error", "clientDataHash must be a SHA-256 hash");
    }

    for (const auto& db : m_backend.openDatabases()) {
        for (const auto* entry : passkeyEntries(db, rpId)) {
            const auto credentialId = passkeyUtils()->getCredentialIdFromEntry(entry);
            if (!allowed.isEmpty() && !allowed.contains(credentialId)) {
                continue;
            }

            const auto assertion = browserPasskeys()->signProviderAssertion(
                entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY),
                clientDataHash,
                entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM),
                readFlag(entry, EntryAttributes::KPEX_PASSKEY_FLAG_BE),
                readFlag(entry, EntryAttributes::KPEX_PASSKEY_FLAG_BS),
                request["userPresent"].toBool(),
                request["userVerified"].toBool());
            if (assertion.signature.isEmpty()) {
                return errorResponse(type, "internal_error", "Could not sign with this passkey");
            }

            const auto userName = passkeyUtils()->getUsernameFromEntry(entry);
            return {{"type", type},
                    {"credentialId", credentialId},
                    {"authenticatorData", QString::fromLatin1(assertion.authenticatorData.toBase64())},
                    {"signature", QString::fromLatin1(assertion.signature.toBase64())},
                    {"userHandle", entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USER_HANDLE)},
                    {"userName", userName},
                    {"userDisplayName", entry->title().isEmpty() ? userName : entry->title()}};
        }
    }
    return errorResponse(type, "not_found", "No matching passkey");
}

QList<PasskeyPrompt::Account> PasskeyProviderHandler::accounts(const QString& rpId, const QJsonArray& allowed)
{
    const auto response =
        handle({{"type", "get_credentials"}, {"rpId", rpId}, {"allowCredentials", allowed}, {"includeDatabase", true}});
    QList<PasskeyPrompt::Account> accounts;
    for (const auto& item : response["credentials"].toArray()) {
        const auto credential = item.toObject();
        accounts << PasskeyPrompt::Account{credential["credentialId"].toString(),
                                           credential["userName"].toString(),
                                           credential["databaseId"].toString(),
                                           credential["databaseName"].toString()};
    }
    return accounts;
}

QSharedPointer<Database> PasskeyProviderHandler::targetDatabase(const QJsonObject& request) const
{
    const auto targetEntry = request["targetEntry"].toObject();
    const auto targetId = targetEntry.isEmpty() ? request["targetDatabase"].toObject()["id"].toString()
                                                : targetEntry["databaseId"].toString();
    // Never fall back to another database than the one the user picked
    for (const auto& db : m_backend.openDatabases()) {
        if (targetId.isEmpty() || databaseId(db) == targetId) {
            return db;
        }
    }
    return {};
}

Entry* PasskeyProviderHandler::replacedEntry(const QSharedPointer<Database>& db, const QJsonObject& request) const
{
    const auto target = request["targetEntry"].toObject();
    if (!target.isEmpty()) {
        auto* entry = db->rootGroup()->findEntryByUuid(Tools::hexToUuid(target["entryUuid"].toString()));
        return entry && isUsable(entry) ? entry : nullptr;
    }

    // One passkey per account, see https://w3c.github.io/webauthn/#sctn-op-make-cred. With two of them, Windows could
    // sign in with the one that the website does not know anymore.
    const auto rpId = request["rpId"].toString();
    const auto userHandle = fromBase64(request["userId"].toString());
    if (rpId.isEmpty() || userHandle.isEmpty()) {
        return nullptr;
    }
    Entry* newest = nullptr;
    for (auto* entry : passkeyEntries(db, rpId)) {
        if (fromBase64(entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USER_HANDLE)) == userHandle
            && (!newest || entry->timeInfo().lastModificationTime() > newest->timeInfo().lastModificationTime())) {
            newest = entry;
        }
    }
    return newest;
}

Entry* PasskeyProviderHandler::excludedEntry(const QSharedPointer<Database>& db, const QJsonObject& request) const
{
    const auto excluded = toStringList(request["excludeCredentials"]);
    // The user may still replace the passkey of an entry that was picked on purpose
    const auto* picked = request["targetEntry"].toObject().isEmpty() ? nullptr : replacedEntry(db, request);
    for (auto* entry : passkeyEntries(db, request["rpId"].toString())) {
        if (entry != picked && excluded.contains(passkeyUtils()->getCredentialIdFromEntry(entry))) {
            return entry;
        }
    }
    return nullptr;
}

QString PasskeyProviderHandler::entryName(const Entry* entry)
{
    return entry->title().isEmpty() ? QObject::tr("(no title)") : entry->title();
}

// All passkeys when rpId is empty
QList<Entry*> PasskeyProviderHandler::passkeyEntries(const QSharedPointer<Database>& db, const QString& rpId) const
{
    QList<Entry*> entries;
    for (auto* entry : db->rootGroup()->entriesRecursive()) {
        const auto entryRpId = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY);
        if (entry->hasPasskey() && !entryRpId.isEmpty() && isUsable(entry)
            && (rpId.isEmpty() || entryRpId.compare(rpId, Qt::CaseInsensitive) == 0)) {
            entries << entry;
        }
    }
    return entries;
}

// The same group as for passkeys from the browser extension
Group* PasskeyProviderHandler::passkeyGroup(const QSharedPointer<Database>& db)
{
    for (auto* group : db->rootGroup()->children()) {
        if (group->name() == PASSKEYS_GROUP_NAME && !group->isRecycled() && group->resolveSearchingEnabled()) {
            return group;
        }
    }
    auto* group = new Group();
    group->setUuid(QUuid::createUuid());
    group->setName(PASSKEYS_GROUP_NAME);
    group->setIcon(PASSKEY_ICON);
    group->setParent(db->rootGroup());
    return group;
}
