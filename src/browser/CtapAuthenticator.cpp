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

#include "CtapAuthenticator.h"

#include "BrowserPasskeys.h"
#include "core/Database.h"
#include "core/Group.h"
#include "crypto/Random.h"

#include <QCborArray>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QtEndian>

#include <utility>

namespace
{
    enum Command : quint8
    {
        MakeCredential = 0x01,
        GetAssertion = 0x02,
        GetInfo = 0x04,
        Reset = 0x07
    };

    constexpr int UNLOCK_POLL_MS = 200;
    // The unlock dialog reports its end shortly before the database is open
    constexpr int MAX_IDLE_POLLS = 5;
    constexpr int CLIENT_DATA_HASH_BYTES = 32;
    constexpr int DECOY_ID_BYTES = 32;
    constexpr int DECOY_SIGNATURE_BYTES = 70;
    constexpr int MAX_USER_ID_BYTES = 64;
    constexpr int MAX_MESSAGE_BYTES = 7609;

    constexpr auto BASE64URL = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;

    QString encode(const QByteArray& data)
    {
        return QString::fromLatin1(data.toBase64(BASE64URL));
    }

    QByteArray decode(const QJsonValue& value)
    {
        return QByteArray::fromBase64(value.toString().toLatin1(), BASE64URL);
    }

    QJsonArray credentialIds(const QCborArray& descriptors)
    {
        QJsonArray ids;
        for (const auto& item : descriptors) {
            const auto descriptor = item.toMap();
            if (descriptor[QLatin1String("type")].toString() == BrowserPasskeys::PUBLIC_KEY) {
                ids.append(encode(descriptor[QLatin1String("id")].toByteArray()));
            }
        }
        return ids;
    }

    // Looks like the answer for an existing passkey, but belongs to none
    QCborMap decoyAssertion(const QString& rpId)
    {
        auto authData = QCryptographicHash::hash(rpId.toUtf8(), QCryptographicHash::Sha256);
        authData.append(static_cast<char>(1 << AuthenticatorFlags::BE | 1 << AuthenticatorFlags::BS));
        authData.append(4, '\0');
        return {{1,
                 QCborMap{{QStringLiteral("id"), randomGen()->randomArray(DECOY_ID_BYTES)},
                          {QStringLiteral("type"), BrowserPasskeys::PUBLIC_KEY}}},
                {2, authData},
                {3, randomGen()->randomArray(DECOY_SIGNATURE_BYTES)}};
    }

    CtapAuthenticator::Status statusFor(const QJsonObject& response)
    {
        const auto code = response["errorCode"].toString();
        if (code.isEmpty()) {
            return CtapAuthenticator::Success;
        }
        if (code == "db_locked") {
            return CtapAuthenticator::UserActionTimeout;
        }
        if (code == "duplicate") {
            return CtapAuthenticator::CredentialExcluded;
        }
        if (code == "not_found") {
            return CtapAuthenticator::NoCredentials;
        }
        return code == "unsupported_algorithm" ? CtapAuthenticator::UnsupportedAlgorithm
                                               : CtapAuthenticator::OtherError;
    }
} // namespace

CtapAuthenticator::CtapAuthenticator(PasskeyProviderHandler::Backend& backend, Ui& ui, QObject* parent)
    : QObject(parent)
    , m_backend(backend)
    , m_handler(backend)
    , m_ui(ui)
{
    m_unlockTimer.setSingleShot(true);
    m_unlockTimer.setInterval(UNLOCK_POLL_MS);
    connect(&m_unlockTimer, &QTimer::timeout, this, [this] { pollUnlock(false); });
}

void CtapAuthenticator::request(quint64 id, const QByteArray& message)
{
    if (m_saving) {
        // Saving can show a message, the passkey must not become the answer to another request
        emit finished(id, QByteArray(1, static_cast<char>(ChannelBusy)));
        return;
    }
    m_active = true;
    m_requestId = id;
    ++m_serial;

    const auto command = message.isEmpty() ? 0 : static_cast<quint8>(message[0]);
    if (command == GetInfo) {
        finish(Success, info());
        return;
    }
    if (command == Reset) {
        finish(NotAllowed);
        return;
    }
    if (command != MakeCredential && command != GetAssertion) {
        finish(InvalidCommand);
        return;
    }

    QCborParserError error;
    const auto params = QCborValue::fromCbor(message.mid(1), &error);
    if (error.error != QCborError::NoError || !params.isMap()) {
        finish(InvalidCbor);
        return;
    }
    if (command == MakeCredential) {
        makeCredential(params.toMap());
    } else {
        getAssertion(params.toMap());
    }
}

void CtapAuthenticator::cancel()
{
    // A passkey that is already being saved must reach the website
    if (m_active && !m_saving) {
        finish(KeepaliveCancel);
        m_ui.cancel();
    }
}

// Keys in canonical order: shorter ones first, see section 6 of the specification
QCborMap CtapAuthenticator::info()
{
    const QCborMap options{{QStringLiteral("rk"), true},
                           {QStringLiteral("up"), true},
                           {QStringLiteral("uv"), true},
                           {QStringLiteral("plat"), false}};
    return {{1, QCborArray{QStringLiteral("FIDO_2_0")}},
            {3, QByteArray::fromHex(BrowserPasskeys::AAGUID.toLatin1())},
            {4, options},
            {5, MAX_MESSAGE_BYTES}};
}

void CtapAuthenticator::makeCredential(const QCborMap& params)
{
    const auto userId = params[3].toMap()[QLatin1String("id")].toByteArray();
    if (params[1].toByteArray().size() != CLIENT_DATA_HASH_BYTES
        || params[2].toMap()[QLatin1String("id")].toString().isEmpty() || userId.isEmpty()
        || userId.size() > MAX_USER_ID_BYTES || !params[4].isArray()) {
        finish(MissingParameter);
        return;
    }
    if (params.contains(8)) {
        // An empty value lets the user choose between several security keys
        if (params[8].toByteArray().isEmpty()) {
            selectKey();
        } else {
            finish(PinAuthInvalid);
        }
        return;
    }

    bool supported = false;
    for (const auto& item : params[4].toArray()) {
        const auto algorithm = item.toMap()[QLatin1String("alg")].toInteger();
        supported = supported || algorithm == WebAuthnAlgorithms::ES256 || algorithm == WebAuthnAlgorithms::EDDSA
                    || algorithm == WebAuthnAlgorithms::RS256;
    }
    if (!supported) {
        finish(UnsupportedAlgorithm);
        return;
    }

    const auto options = params[7].toMap();
    if (!options[QLatin1String("up")].toBool(true)) {
        finish(InvalidOption);
        return;
    }
    const auto verify = options[QLatin1String("uv")].toBool();

    whenUnlocked([this, params, verify] {
        const auto databases = m_backend.openDatabases();
        const auto& db = databases.first();
        Prompt prompt;
        prompt.action = Prompt::Register;
        prompt.rpId = params[2].toMap()[QLatin1String("id")].toString();
        prompt.accounts << Account{{},
                                   params[3].toMap()[QLatin1String("name")].toString(),
                                   db->rootGroup()->uuidToHex(),
                                   PasskeyProviderHandler::databaseName(db)};
        prompt.verify = verify;
        const auto userId = encode(params[3].toMap()[QLatin1String("id")].toByteArray());
        // An excluded passkey stays, the request fails after the prompt
        const QJsonObject excluded{{"rpId", prompt.rpId}, {"excludeCredentials", credentialIds(params[5].toArray())}};
        for (const auto& database : databases) {
            const auto* existing = m_handler.excludedEntry(database, excluded);
            if (existing && prompt.existingEntry.isEmpty()) {
                prompt.existingEntry = PasskeyProviderHandler::entryName(existing);
            }
        }
        const auto* entry = m_handler.replacedEntry(db, {{"rpId", prompt.rpId}, {"userId", userId}});
        if (entry && prompt.existingEntry.isEmpty()) {
            prompt.replacedEntry = PasskeyProviderHandler::entryName(entry);
        }
        ask(prompt, [this, params, verify, id = prompt.accounts.first().databaseId](int) {
            auto target = params;
            target[QLatin1String("database")] = id;
            createPasskey(target, verify);
        });
    });
}

void CtapAuthenticator::createPasskey(const QCborMap& params, bool verify)
{
    const auto rp = params[2].toMap();
    const auto user = params[3].toMap();
    const auto rpId = rp[QLatin1String("id")].toString();

    // Only told after the user agreed, a website could otherwise find out about existing accounts
    const auto excluded = params[5].toArray();
    if (!excluded.isEmpty() && !findAccounts(rpId, excluded).isEmpty()) {
        finish(CredentialExcluded);
        return;
    }

    QJsonArray algorithms;
    for (const auto& item : params[4].toArray()) {
        algorithms.append(item.toMap()[QLatin1String("alg")].toInteger());
    }
    m_saving = true;
    const auto created =
        m_handler.handle({{"type", "make_credential"},
                          {"rpId", rpId},
                          {"rpName", rp[QLatin1String("name")].toString()},
                          {"userId", encode(user[QLatin1String("id")].toByteArray())},
                          {"userName", user[QLatin1String("name")].toString()},
                          {"pubKeyCredParams", algorithms},
                          {"targetDatabase", QJsonObject{{"id", params[QLatin1String("database")].toString()}}}});
    m_saving = false;
    if (created.contains("errorCode")) {
        finish(statusFor(created));
        return;
    }

    const auto credentialId = decode(created["credentialId"]);
    quint8 flags = 1 << AuthenticatorFlags::UP | 1 << AuthenticatorFlags::BE | 1 << AuthenticatorFlags::BS
                   | 1 << AuthenticatorFlags::AT;
    if (verify) {
        flags |= 1 << AuthenticatorFlags::UV;
    }
    auto authData = QCryptographicHash::hash(rpId.toUtf8(), QCryptographicHash::Sha256);
    authData.append(static_cast<char>(flags));
    authData.append(4, '\0'); // Signature counter, not used for passkeys that are synchronized
    authData.append(QByteArray::fromHex(BrowserPasskeys::AAGUID.toLatin1()));
    QByteArray length(2, '\0');
    qToBigEndian<quint16>(static_cast<quint16>(credentialId.size()), length.data());
    authData.append(length + credentialId + decode(created["coseKey"]));

    finish(Success, {{1, QStringLiteral("none")}, {2, authData}, {3, QCborMap()}});
}

void CtapAuthenticator::getAssertion(const QCborMap& params)
{
    const auto rpId = params[1].toString();
    if (rpId.isEmpty() || params[2].toByteArray().size() != CLIENT_DATA_HASH_BYTES) {
        finish(MissingParameter);
        return;
    }
    if (params.contains(6)) {
        if (params[6].toByteArray().isEmpty()) {
            selectKey();
        } else {
            finish(PinAuthInvalid);
        }
        return;
    }
    const auto options = params[5].toMap();
    const auto userPresent = options[QLatin1String("up")].toBool(true);
    const auto verify = options[QLatin1String("uv")].toBool();
    // Windows asks this way before a sign-in without a user name and gives up after an error. The real answer would
    // tell everybody which websites the user has accounts for, so it is always the same and never valid.
    if (!userPresent && params[3].toArray().isEmpty()) {
        finish(Success, decoyAssertion(rpId));
        return;
    }

    whenUnlocked([this, params, rpId, userPresent, verify] {
        const auto allowed = params[3].toArray();
        const auto accounts = findAccounts(rpId, allowed);
        if (accounts.isEmpty() && !allowed.isEmpty()) {
            finish(NoCredentials);
            return;
        }
        // Windows first checks whether this key knows the passkey. The answer is not valid for signing in.
        if (!userPresent) {
            sign(params, accounts.first(), false, false);
            return;
        }
        Prompt prompt;
        prompt.action = Prompt::SignIn;
        prompt.rpId = rpId;
        prompt.accounts = accounts;
        prompt.verify = verify;
        ask(prompt, [this, params, accounts, verify](int choice) {
            if (accounts.isEmpty()) {
                finish(NoCredentials);
            } else {
                sign(params, accounts[choice], true, verify);
            }
        });
    });
}

void CtapAuthenticator::sign(const QCborMap& params, const Account& account, bool userPresent, bool verify)
{
    const auto signedData = m_handler.handle({{"type", "get_assertion"},
                                              {"rpId", params[1].toString()},
                                              {"clientDataHash", QString::fromLatin1(params[2].toByteArray().toBase64())},
                                              {"allowCredentials", QJsonArray{account.credentialId}},
                                              {"userPresent", userPresent},
                                              {"userVerified", verify}});
    if (signedData.contains("errorCode")) {
        finish(statusFor(signedData));
        return;
    }
    QCborMap response{{1,
                       QCborMap{{QStringLiteral("id"), decode(signedData["credentialId"])},
                                {QStringLiteral("type"), BrowserPasskeys::PUBLIC_KEY}}},
                      {2, QByteArray::fromBase64(signedData["authenticatorData"].toString().toLatin1())},
                      {3, QByteArray::fromBase64(signedData["signature"].toString().toLatin1())}};
    const auto userHandle = decode(signedData["userHandle"]);
    if (userPresent && !userHandle.isEmpty()) {
        response.insert(4, QCborMap{{QStringLiteral("id"), userHandle}});
    }
    finish(Success, response);
}

void CtapAuthenticator::selectKey()
{
    ask({}, [this](int) { finish(PinNotSet); });
}

QList<CtapAuthenticator::Account> CtapAuthenticator::findAccounts(const QString& rpId, const QCborArray& allowed)
{
    const auto ids = credentialIds(allowed);
    if (ids.isEmpty() && !allowed.isEmpty()) {
        return {};
    }
    return m_handler.accounts(rpId, ids);
}

void CtapAuthenticator::ask(const Prompt& prompt, std::function<void(int)> accepted)
{
    m_ui.ask(prompt,
             [this, serial = m_serial, count = prompt.accounts.size(), accepted = std::move(accepted)](int choice) {
                 // The request may have been canceled in the meantime
                 if (!m_active || serial != m_serial) {
                     return;
                 }
                 if (choice < 0 || (count > 0 && choice >= count)) {
                     finish(UserActionTimeout);
                     return;
                 }
                 accepted(choice);
             });
}

void CtapAuthenticator::whenUnlocked(std::function<void()> next)
{
    m_afterUnlock = std::move(next);
    m_idlePolls = 0;
    pollUnlock(true);
}

void CtapAuthenticator::pollUnlock(bool show)
{
    const auto serial = m_serial;
    const auto state = m_handler.handle({{"type", "unlock_database"}, {"bringToFront", show}});
    if (!m_active || m_serial != serial) {
        return;
    }
    if (state["unlocked"].toBool()) {
        const auto next = std::exchange(m_afterUnlock, {});
        next();
        return;
    }
    m_idlePolls = state["busy"].toBool() ? 0 : m_idlePolls + 1;
    if (m_idlePolls >= MAX_IDLE_POLLS) {
        finish(UserActionTimeout);
        return;
    }
    m_unlockTimer.start();
}

void CtapAuthenticator::finish(Status status, const QCborMap& response)
{
    if (!m_active) {
        return;
    }
    m_active = false;
    m_unlockTimer.stop();
    m_afterUnlock = {};
    QByteArray message(1, static_cast<char>(status));
    if (!response.isEmpty()) {
        message.append(response.toCborValue().toCbor());
    }
    emit finished(m_requestId, message);
}
