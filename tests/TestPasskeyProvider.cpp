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

#include "TestPasskeyProvider.h"

#include "browser/PasskeyAppRequests.h"
#include "browser/PasskeyProviderHandler.h"
#include "config-keepassx.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"

#include <QCborMap>
#include <QCborValue>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QTest>

#include <botan/data_src.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>

QTEST_GUILESS_MAIN(TestPasskeyProvider)

namespace
{
    const QString RP_ID = QStringLiteral("example.com");

    class FakeBackend : public PasskeyProviderHandler::Backend
    {
    public:
        QList<QSharedPointer<Database>> databases;
        bool dialogOpen = false;
        bool saveResult = true;
        int saves = 0;

        QList<QSharedPointer<Database>> openDatabases() override
        {
            return databases;
        }
        bool requestUnlock(bool show) override
        {
            dialogOpen = dialogOpen || show;
            return dialogOpen;
        }
        bool saveDatabase(const QSharedPointer<Database>&) override
        {
            ++saves;
            return saveResult;
        }
    };

    struct Fixture
    {
        FakeBackend backend;
        PasskeyProviderHandler handler{backend};
        QSharedPointer<Database> db = QSharedPointer<Database>::create();

        Fixture()
        {
            backend.databases << db;
        }
        QJsonObject create(QJsonObject extra = {})
        {
            QJsonObject request{{"type", "make_credential"},
                                {"rpId", RP_ID},
                                {"rpName", "Example"},
                                {"userId", "dXNlcg"},
                                {"userName", "alice"},
                                {"pubKeyCredParams", QJsonArray{-7}}};
            for (auto it = extra.constBegin(); it != extra.constEnd(); ++it) {
                request[it.key()] = it.value();
            }
            return handler.handle(request);
        }
        QJsonObject signIn(const QJsonArray& allowed, const QByteArray& hash)
        {
            return handler.handle({{"type", "get_assertion"},
                                   {"rpId", RP_ID},
                                   {"clientDataHash", QString::fromLatin1(hash.toBase64())},
                                   {"allowCredentials", allowed},
                                   {"userPresent", true},
                                   {"userVerified", true}});
        }
    };

    class FakeUi : public PasskeyPrompt::Ui
    {
    public:
        int choice = 0;
        QList<PasskeyPrompt> prompts;
        std::function<void()> whileAsking;

        void ask(const PasskeyPrompt& prompt, std::function<void(int)> done) override
        {
            prompts << prompt;
            if (whileAsking) {
                whileAsking();
            }
            done(choice);
        }
        void cancel() override
        {
        }
    };

    QByteArray testHash()
    {
        return QCryptographicHash::hash("client data", QCryptographicHash::Sha256);
    }
} // namespace

void TestPasskeyProvider::initTestCase()
{
    QVERIFY(Crypto::init());
}

void TestPasskeyProvider::testLockedDatabase()
{
    FakeBackend backend;
    PasskeyProviderHandler handler(backend);
    QCOMPARE(handler.handle({{"type", "ping"}})["status"].toString(), QString("no_database"));
    for (const auto& type : {"get_credentials", "find_matching_entries", "make_credential", "get_assertion"}) {
        QCOMPARE(handler.handle({{"type", type}, {"rpId", RP_ID}})["errorCode"].toString(), QString("db_locked"));
    }
}

void TestPasskeyProvider::testUnlock()
{
    FakeBackend backend;
    PasskeyProviderHandler handler(backend);
    const auto ask = [&](bool show) {
        return handler.handle({{"type", "unlock_database"}, {"bringToFront", show}});
    };

    auto response = ask(true);
    QVERIFY(response["busy"].toBool());
    QVERIFY(!response["unlocked"].toBool());

    // Canceled: the app must not ask again
    backend.dialogOpen = false;
    response = ask(false);
    QVERIFY(!response["busy"].toBool());
    QVERIFY(!response["unlocked"].toBool());

    backend.databases << QSharedPointer<Database>::create();
    QVERIFY(ask(false)["unlocked"].toBool());
}

void TestPasskeyProvider::testDatabaseName()
{
    Fixture f;
    const auto name = [&] {
        return f.handler.handle({{"type", "get_databases"}})["databases"].toArray()[0].toObject()["name"].toString();
    };
    f.db->setFilePath("/some/where/Private.kdbx");
    QCOMPARE(name(), QString("Private"));
    f.db->metadata()->setName("My passwords");
    QCOMPARE(name(), QString("My passwords"));
}

void TestPasskeyProvider::testCreateAndSignIn_data()
{
    QTest::addColumn<int>("algorithm");
    QTest::addColumn<QString>("padding");
    QTest::newRow("ES256") << -7 << "EMSA1(SHA-256)";
    QTest::newRow("EdDSA") << -8 << "Pure";
    QTest::newRow("RS256") << -257 << "EMSA3(SHA-256)";
}

void TestPasskeyProvider::testCreateAndSignIn()
{
    QFETCH(int, algorithm);
    QFETCH(QString, padding);
    Fixture f;

    const auto created = f.create({{"pubKeyCredParams", QJsonArray{algorithm}}});
    QVERIFY2(!created.contains("errorCode"), qPrintable(created["errorMessage"].toString()));
    const auto cose = QCborValue::fromCbor(
                          QByteArray::fromBase64(created["coseKey"].toString().toLatin1(), QByteArray::Base64UrlEncoding))
                          .toMap();
    QCOMPARE(cose[3].toInteger(), static_cast<qint64>(algorithm));

    const auto id = created["credentialId"].toString();
    const auto response = f.signIn({id}, testHash());
    QVERIFY2(!response.contains("errorCode"), qPrintable(response["errorMessage"].toString()));
    QCOMPARE(response["credentialId"].toString(), id);
    QCOMPARE(response["userHandle"].toString(), QString("dXNlcg"));

    const auto authData = QByteArray::fromBase64(response["authenticatorData"].toString().toLatin1());
    QCOMPARE(authData.size(), 37);
    QCOMPARE(authData.left(32), QCryptographicHash::hash(RP_ID.toUtf8(), QCryptographicHash::Sha256));
    QCOMPARE(static_cast<quint8>(authData[32]), static_cast<quint8>(0x1D)); // UP, UV, BE, BS

    // The signature must cover the hash as received, not a hash of the hash
    const auto* entry = f.db->rootGroup()->entriesRecursive().first();
    const auto pem = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM).toUtf8();
    Botan::DataSource_Memory source(reinterpret_cast<const uint8_t*>(pem.constData()), pem.size());
    const auto key = Botan::PKCS8::load_key(source);
#ifdef WITH_BOTAN3
    const auto format = algorithm == -7 ? Botan::Signature_Format::DerSequence : Botan::Signature_Format::Standard;
    const auto publicKey = key->public_key();
    Botan::PK_Verifier verifier(*publicKey, padding.toStdString(), format);
#else
    const auto format = algorithm == -7 ? Botan::DER_SEQUENCE : Botan::IEEE_1363;
    Botan::PK_Verifier verifier(*key, padding.toStdString(), format);
#endif
    const auto data = authData + testHash();
    const auto signature = QByteArray::fromBase64(response["signature"].toString().toLatin1());
    QVERIFY(verifier.verify_message(reinterpret_cast<const uint8_t*>(data.constData()),
                                    data.size(),
                                    reinterpret_cast<const uint8_t*>(signature.constData()),
                                    signature.size()));
}

void TestPasskeyProvider::testCreateSavesDatabase()
{
    Fixture f;
    f.create();
    QCOMPARE(f.backend.saves, 1);

    f.backend.saveResult = false;
    const auto response = f.create();
    QCOMPARE(response["errorCode"].toString(), QString("internal_error"));
    QVERIFY(!response.contains("credentialId"));
}

void TestPasskeyProvider::testCreateRejectsUnknownDatabase()
{
    Fixture f;
    const auto response = f.create({{"targetDatabase", QJsonObject{{"id", "00112233445566778899aabbccddeeff"}}}});
    QCOMPARE(response["errorCode"].toString(), QString("db_locked"));
    QVERIFY(f.db->rootGroup()->entriesRecursive().isEmpty());
}

void TestPasskeyProvider::testExcludedCredential()
{
    Fixture f;
    const auto id = f.create()["credentialId"].toString();
    QCOMPARE(f.create({{"excludeCredentials", QJsonArray{id}}})["errorCode"].toString(), QString("duplicate"));
}

void TestPasskeyProvider::testUnsupportedAlgorithm()
{
    Fixture f;
    const auto response = f.create({{"pubKeyCredParams", QJsonArray{-50}}});
    QCOMPARE(response["errorCode"].toString(), QString("unsupported_algorithm"));
}

void TestPasskeyProvider::testReplaceKeepsHistory()
{
    Fixture f;
    const auto oldId = f.create()["credentialId"].toString();
    auto* entry = f.db->rootGroup()->entriesRecursive().first();
    const QJsonObject target{{"entryUuid", entry->uuidToHex()}, {"databaseId", f.db->rootGroup()->uuidToHex()}};

    const auto newId = f.create({{"targetEntry", target}})["credentialId"].toString();
    QVERIFY(!newId.isEmpty());
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 1);
    QCOMPARE(entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID), newId);
    QCOMPARE(entry->historyItems().size(), 1);
    QCOMPARE(entry->historyItems().first()->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID), oldId);
}

void TestPasskeyProvider::testOnePasskeyPerAccount()
{
    Fixture f;
    const auto oldId = f.create({{"userId", "-_8"}})["credentialId"].toString();
    auto* entry = f.db->rootGroup()->entriesRecursive().first();
    entry->setTitle("My entry");

    // The same account, written in the other alphabet
    const QJsonObject again{{"userId", "+/8="}};
    FakeUi ui;
    ui.choice = -1;
    PasskeyAppRequests app(f.backend, ui);
    app.handle({{"type", "make_credential"}, {"rpId", RP_ID}, {"userId", again["userId"]}}, [](const QJsonObject&) {});
    QCOMPARE(ui.prompts.last().replacedEntry, QString("My entry"));
    QCOMPARE(entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID), oldId);

    const auto newId = f.create(again)["credentialId"].toString();
    QVERIFY(!newId.isEmpty());
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 1);
    QCOMPARE(entry->title(), QString("My entry"));
    QCOMPARE(f.signIn({}, testHash())["credentialId"].toString(), newId);
    QCOMPARE(entry->historyItems().last()->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID), oldId);

    // Other accounts, other websites and accounts without an ID get their own entry
    f.create({{"userId", "Ym9i"}});
    f.create({{"userId", "-_8"}, {"rpId", "example.org"}});
    f.create({{"userId", ""}});
    f.create({{"userId", ""}});
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 5);
}

void TestPasskeyProvider::testRecycledEntryIsIgnored()
{
    Fixture f;
    const auto id = f.create()["credentialId"].toString();
    f.db->metadata()->setRecycleBinEnabled(true);
    f.db->recycleEntry(f.db->rootGroup()->entriesRecursive().first());
    // The recycle bin is not searched by default, which would hide its entries as well
    f.db->metadata()->recycleBin()->setSearchingEnabled(Group::Enable);

    QVERIFY(f.handler.handle({{"type", "get_credentials"}})["credentials"].toArray().isEmpty());
    QCOMPARE(f.signIn({id}, testHash())["errorCode"].toString(), QString("not_found"));
}

void TestPasskeyProvider::testMatchingEntries_data()
{
    QTest::addColumn<QString>("url");
    QTest::addColumn<bool>("matches");
    QTest::newRow("same") << "https://example.com/login" << true;
    QTest::newRow("subdomain") << "https://www.example.com" << true;
    QTest::newRow("no scheme") << "example.com" << true;
    QTest::newRow("lookalike prefix") << "https://myexample.com" << false;
    QTest::newRow("lookalike suffix") << "https://example.com.evil.org" << false;
    QTest::newRow("top level domain") << "https://com" << false;
    QTest::newRow("empty") << "" << false;
}

void TestPasskeyProvider::testMatchingEntries()
{
    QFETCH(QString, url);
    QFETCH(bool, matches);
    Fixture f;
    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setGroup(f.db->rootGroup());
    entry->setUrl(url);

    const auto response = f.handler.handle({{"type", "find_matching_entries"}, {"rpId", RP_ID}});
    QCOMPARE(response["entries"].toArray().size(), matches ? 1 : 0);
}

void TestPasskeyProvider::testInvalidRequests()
{
    Fixture f;
    QCOMPARE(f.handler.handle({})["errorCode"].toString(), QString("internal_error"));
    QCOMPARE(f.handler.handle({{"type", "get_assertion"}})["errorCode"].toString(), QString("internal_error"));
    f.create();
    QCOMPARE(f.signIn({}, "short")["errorCode"].toString(), QString("internal_error"));
}

void TestPasskeyProvider::testFailedSaveIsUndone()
{
    Fixture f;
    f.backend.saveResult = false;
    f.create();
    QVERIFY(f.db->rootGroup()->entriesRecursive().isEmpty());

    f.backend.saveResult = true;
    const auto oldId = f.create()["credentialId"].toString();
    auto* entry = f.db->rootGroup()->entriesRecursive().first();
    f.backend.saveResult = false;
    const QJsonObject target{{"entryUuid", entry->uuidToHex()}, {"databaseId", f.db->rootGroup()->uuidToHex()}};
    QVERIFY(!f.create({{"targetEntry", target}}).contains("credentialId"));
    QCOMPARE(entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID), oldId);
    QCOMPARE(entry->historyItems().size(), 0);
}

void TestPasskeyProvider::testPlaceholders()
{
    Fixture f;
    auto* secret = new Entry();
    secret->setUuid(QUuid::createUuid());
    secret->setGroup(f.db->rootGroup());
    secret->setTitle("Bank");
    secret->setPassword("secret");
    const auto reference = QString("{REF:P@I:%1}").arg(secret->uuidToHex());

    const auto id = f.create({{"userName", reference}, {"rpName", reference}})["credentialId"].toString();
    QVERIFY(!id.isEmpty());
    for (auto* entry : f.db->rootGroup()->entriesRecursive()) {
        if (entry != secret) {
            QVERIFY(!entry->resolveMultiplePlaceholders(entry->username()).contains("secret"));
            QVERIFY(!entry->resolveMultiplePlaceholders(entry->title()).contains("secret"));
            // The website gets its own name back
            QCOMPARE(entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USERNAME), reference);
        }
    }
}

void TestPasskeyProvider::testPresenceIsNotAssumed()
{
    Fixture f;
    f.create();
    const auto response = f.handler.handle({{"type", "get_assertion"},
                                            {"rpId", RP_ID},
                                            {"clientDataHash", QString::fromLatin1(testHash().toBase64())}});
    const auto authData = QByteArray::fromBase64(response["authenticatorData"].toString().toLatin1());
    QVERIFY(authData.size() >= 37);
    QCOMPARE(static_cast<int>(authData[32] & 0x05), 0);
}

void TestPasskeyProvider::testAppNeedsConsent()
{
    Fixture f;
    FakeUi ui;
    PasskeyAppRequests app(f.backend, ui);
    QList<QJsonObject> responses;
    const auto send = [&](const QJsonObject& request) {
        app.handle(request, [&](const QJsonObject& response) { responses << response; });
    };
    const QJsonObject create{{"type", "make_credential"},
                             {"rpId", RP_ID},
                             {"userId", "dXNlcg"},
                             {"userName", "alice"},
                             {"pubKeyCredParams", QJsonArray{-7}}};
    const QJsonObject signIn{{"type", "get_assertion"},
                             {"rpId", RP_ID},
                             {"clientDataHash", QString::fromLatin1(testHash().toBase64())},
                             {"userPresent", true},
                             {"userVerified", true}};

    ui.choice = -1;
    send(create);
    QVERIFY(responses.last().contains("errorCode"));
    QVERIFY(f.db->rootGroup()->entriesRecursive().isEmpty());
    ui.choice = 0;
    send(create);
    QVERIFY(responses.last().contains("credentialId"));
    QCOMPARE(ui.prompts.size(), 2);
    QCOMPARE(ui.prompts.last().action, PasskeyPrompt::Register);
    QCOMPARE(ui.prompts.last().rpId, RP_ID);

    ui.choice = -1;
    send(signIn);
    QVERIFY(responses.last().contains("errorCode"));
    QVERIFY(!responses.last().contains("signature"));
    ui.choice = 0;
    send(signIn);
    QCOMPARE(ui.prompts.size(), 4);
    const auto authData = QByteArray::fromBase64(responses.last()["authenticatorData"].toString().toLatin1());
    QVERIFY(authData.size() >= 37);
    QCOMPARE(static_cast<int>(authData[32] & 0x05), 0x05);

    // Everything else is answered without a prompt, and unknown passkeys as well
    send({{"type", "ping"}});
    QCOMPARE(responses.last()["status"].toString(), QString("ready"));
    auto unknown = signIn;
    unknown["allowCredentials"] = QJsonArray{"unknown"};
    send(unknown);
    QCOMPARE(responses.last()["errorCode"].toString(), QString("not_found"));
    QCOMPARE(ui.prompts.size(), 4);
    QCOMPARE(responses.size(), 6);
}

void TestPasskeyProvider::testAppIsRetired()
{
    Fixture f;
    FakeUi ui;
    PasskeyAppRequests app(f.backend, ui);
    const auto send = [&](const QJsonObject& request) {
        QJsonObject result;
        app.handle(request, [&](const QJsonObject& response) { result = response; });
        return result;
    };
    const QJsonObject create{{"type", "make_credential"},
                             {"rpId", RP_ID},
                             {"userId", "dXNlcg"},
                             {"userName", "alice"},
                             {"pubKeyCredParams", QJsonArray{-7}}};
    const QJsonObject signIn{{"type", "get_assertion"},
                             {"rpId", RP_ID},
                             {"clientDataHash", QString::fromLatin1(testHash().toBase64())}};
    const QJsonObject list{{"type", "get_credentials"}};
    QVERIFY(send(create).contains("credentialId"));
    QCOMPARE(send(list)["credentials"].toArray().size(), 1);

    app.setRetired(true);
    const auto prompts = ui.prompts.size();
    QVERIFY(send(create).contains("errorCode"));
    QVERIFY(send(signIn).contains("errorCode"));
    QCOMPARE(ui.prompts.size(), prompts);

    // The list is cleared with a locked database as well, which would be an error otherwise
    f.backend.databases.clear();
    QCOMPARE(send({{"type", "ping"}})["status"].toString(), QString("ready"));
    const auto cleared = send(list);
    QVERIFY(!cleared.contains("errorCode"));
    QVERIFY(cleared["credentials"].isArray());
    QVERIFY(cleared["credentials"].toArray().isEmpty());

    f.backend.databases << f.db;
    app.setRetired(false);
    QCOMPARE(send(list)["credentials"].toArray().size(), 1);
}

void TestPasskeyProvider::testAppShowsReplacedEntry()
{
    Fixture f;
    f.create();
    auto* entry = f.db->rootGroup()->entriesRecursive().first();
    entry->setTitle("My entry");
    FakeUi ui;
    ui.choice = -1;
    PasskeyAppRequests app(f.backend, ui);
    const QJsonObject target{{"entryUuid", entry->uuidToHex()}, {"databaseId", f.db->rootGroup()->uuidToHex()}};
    app.handle({{"type", "make_credential"}, {"rpId", RP_ID}, {"targetEntry", target}}, [](const QJsonObject&) {});
    QCOMPARE(ui.prompts.size(), 1);
    QCOMPARE(ui.prompts[0].replacedEntry, QString("My entry"));
}

void TestPasskeyProvider::testAppShowsExistingEntry()
{
    Fixture f;
    const auto id = f.create()["credentialId"].toString();
    auto* entry = f.db->rootGroup()->entriesRecursive().first();
    entry->setTitle("My entry");
    FakeUi ui;
    PasskeyAppRequests app(f.backend, ui);
    QJsonObject response;
    QJsonObject request{{"type", "make_credential"},
                        {"rpId", RP_ID},
                        {"userId", entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USER_HANDLE)},
                        {"excludeCredentials", QJsonArray{id}}};
    app.handle(request, [&](const QJsonObject& result) { response = result; });
    QCOMPARE(response["errorCode"].toString(), QString("duplicate"));
    QCOMPARE(ui.prompts.last().existingEntry, QString("My entry"));
    QVERIFY(ui.prompts.last().replacedEntry.isEmpty());

    // Picked on purpose, so it is replaced
    request["targetEntry"] = QJsonObject{{"entryUuid", entry->uuidToHex()}, {"databaseId", f.db->rootGroup()->uuidToHex()}};
    app.handle(request, [&](const QJsonObject& result) { response = result; });
    QVERIFY(response.contains("credentialId"));
    QVERIFY(ui.prompts.last().existingEntry.isEmpty());
    QCOMPARE(ui.prompts.last().replacedEntry, QString("My entry"));
}

void TestPasskeyProvider::testAppSavesToShownDatabase()
{
    Fixture f;
    const auto other = QSharedPointer<Database>::create();
    FakeUi ui;
    // The user switches to another database, which is the first one then
    ui.whileAsking = [&] { f.backend.databases.prepend(other); };
    PasskeyAppRequests app(f.backend, ui);
    app.handle({{"type", "make_credential"}, {"rpId", RP_ID}, {"userId", "dXNlcg"}}, [](const QJsonObject&) {});
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 1);
    QVERIFY(other->rootGroup()->entriesRecursive().isEmpty());
}
