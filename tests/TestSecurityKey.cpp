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

#include "TestSecurityKey.h"

#include "browser/CtapAuthenticator.h"
#include "browser/SecurityKeyDevice.h"
#include "browser/SecurityKeyPolicy.h"
#include "config-keepassx.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "crypto/Crypto.h"

#include <QCborArray>
#include <QCborMap>
#include <QCryptographicHash>
#include <QDeadlineTimer>
#include <QTcpSocket>
#include <QTest>
#include <QtEndian>

#include <botan/data_src.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>

QTEST_GUILESS_MAIN(TestSecurityKey)

namespace
{
    const QString RP_ID = QStringLiteral("example.com");
    constexpr quint8 FLAG_UP = 0x01;
    constexpr quint8 FLAG_UV = 0x04;
    constexpr quint8 CBOR = 0x10;
    constexpr quint8 CANCEL = 0x11;
    constexpr quint8 ERROR_REPLY = 0x3F;
    constexpr quint8 KEEPALIVE = 0x3B;

    class FakeBackend : public PasskeyProviderHandler::Backend
    {
    public:
        QList<QSharedPointer<Database>> databases;
        bool dialogOpen = false;
        int dialogs = 0;
        std::function<void()> whileSaving;

        QList<QSharedPointer<Database>> openDatabases() override
        {
            return databases;
        }
        bool requestUnlock(bool show) override
        {
            if (show) {
                dialogOpen = true;
                ++dialogs;
            }
            return dialogOpen;
        }
        bool saveDatabase(const QSharedPointer<Database>&) override
        {
            if (whileSaving) {
                whileSaving();
            }
            return true;
        }
    };

    class FakeUi : public CtapAuthenticator::Ui
    {
    public:
        // Answers at once, unless wait is set
        int choice = 0;
        bool wait = false;
        int canceled = 0;
        QList<CtapAuthenticator::Prompt> prompts;
        std::function<void(int)> pending;

        void ask(const CtapAuthenticator::Prompt& prompt, std::function<void(int)> done) override
        {
            prompts << prompt;
            if (wait) {
                pending = std::move(done);
            } else {
                done(choice);
            }
        }
        void cancel() override
        {
            ++canceled;
            if (pending) {
                pending(-1);
            }
        }
    };

    struct Message
    {
        quint32 channel = 0;
        quint8 command = 0;
        QByteArray payload;

        quint8 status() const
        {
            return payload.isEmpty() ? 0xFF : static_cast<quint8>(payload[0]);
        }
        QCborMap map() const
        {
            return QCborValue::fromCbor(payload.mid(1)).toMap();
        }
    };

    template <typename T> QByteArray big(T value)
    {
        QByteArray bytes(sizeof(T), '\0');
        qToBigEndian<T>(value, bytes.data());
        return bytes;
    }

    // Talks to the key like the USB/IP driver and Windows do
    class Computer
    {
    public:
        QTcpSocket socket;
        quint32 sequence = 0;

        bool plugIn(const SecurityKeyDevice& key, const QString& busId)
        {
            socket.connectToHost(QHostAddress::LocalHost, key.port());
            if (!QTest::qWaitFor([&] { return socket.state() == QAbstractSocket::ConnectedState; })) {
                return false;
            }
            socket.write(QByteArray::fromHex("0111800300000000") + busId.toLatin1().leftJustified(32, '\0'));
            const auto done = [&] {
                return socket.bytesAvailable() >= 320 || socket.state() != QAbstractSocket::ConnectedState;
            };
            return QTest::qWaitFor(done) && socket.read(320).startsWith(QByteArray::fromHex("0111000300000000"));
        }

        void submit(quint32 direction, quint32 endpoint, int length, const QByteArray& setup, const QByteArray& data)
        {
            socket.write(big<quint32>(1) + big<quint32>(++sequence) + big<quint32>(0x10001) + big<quint32>(direction)
                         + big<quint32>(endpoint) + big<quint32>(0) + big<qint32>(length) + QByteArray(12, '\0')
                         + setup.leftJustified(8, '\0') + data);
        }

        // Returns the status and the data of the next answer
        QPair<int, QByteArray> answer(bool in)
        {
            if (!QTest::qWaitFor([&] { return socket.bytesAvailable() >= 48; })) {
                return {-1, {}};
            }
            const auto header = socket.read(48);
            const auto length = in ? qFromBigEndian<qint32>(header.constData() + 24) : 0;
            QTest::qWaitFor([&] { return socket.bytesAvailable() >= length; });
            return {qFromBigEndian<qint32>(header.constData() + 20), socket.read(length)};
        }

        QPair<int, QByteArray> control(const QByteArray& setup)
        {
            submit(1, 0, 255, QByteArray::fromHex(setup), {});
            return answer(true);
        }

        void sendReport(const QByteArray& report)
        {
            submit(0, 1, 64, {}, report.leftJustified(64, '\0'));
            answer(false);
        }

        void send(quint32 channel, quint8 command, const QByteArray& payload)
        {
            sendReport(big(channel) + char(command | 0x80) + big<quint16>(payload.size()) + payload.left(57));
            int position = 57;
            for (char part = 0; position < payload.size(); ++part, position += 59) {
                sendReport(big(channel) + part + payload.mid(position, 59));
            }
        }

        Message receive(bool skipKeepalive = true)
        {
            Message message;
            int length = 0;
            // A key that never answers still sends keepalive messages
            const QDeadlineTimer limit(10000);
            do {
                if (limit.hasExpired()) {
                    return {};
                }
                submit(1, 1, 64, {}, {});
                const auto report = answer(true).second;
                if (report.size() != 64) {
                    return {};
                }
                if (report[4] & 0x80) {
                    message.channel = qFromBigEndian<quint32>(report.constData());
                    message.command = static_cast<quint8>(report[4]) & 0x7F;
                    length = qFromBigEndian<quint16>(report.constData() + 5);
                    message.payload = report.mid(7, length);
                } else {
                    message.payload += report.mid(5, length - message.payload.size());
                }
            } while (message.payload.size() < length || (skipKeepalive && message.command == KEEPALIVE));
            return message;
        }

        quint32 openChannel()
        {
            send(0xFFFFFFFF, 0x06, "12345678");
            const auto response = receive();
            return response.payload.startsWith("12345678") && response.payload.size() == 17
                       ? qFromBigEndian<quint32>(response.payload.constData() + 8)
                       : 0;
        }
    };

    QByteArray testHash()
    {
        return QCryptographicHash::hash("client data", QCryptographicHash::Sha256);
    }

    QCborMap descriptor(const QByteArray& id)
    {
        return {{QStringLiteral("id"), id}, {QStringLiteral("type"), QStringLiteral("public-key")}};
    }

    struct Fixture
    {
        FakeBackend backend;
        FakeUi ui;
        CtapAuthenticator authenticator{backend, ui};
        QScopedPointer<SecurityKeyDevice> device{new SecurityKeyDevice()};
        SecurityKeyDevice& key = *device;
        Computer computer;
        QSharedPointer<Database> db = QSharedPointer<Database>::create();
        quint32 channel = 0;

        explicit Fixture(bool plugIn = true)
        {
            backend.databases << db;
            QObject::connect(&key, &SecurityKeyDevice::requestReceived, &authenticator, &CtapAuthenticator::request);
            QObject::connect(&key, &SecurityKeyDevice::requestCanceled, &authenticator, &CtapAuthenticator::cancel);
            QObject::connect(&authenticator, &CtapAuthenticator::finished, &key, &SecurityKeyDevice::respond);
            if (key.isListening() && plugIn && computer.plugIn(key, key.busId())) {
                channel = computer.openChannel();
            }
        }

        void start(quint8 command, const QCborMap& params)
        {
            computer.send(channel, CBOR, char(command) + params.toCborValue().toCbor());
        }

        Message registerPasskey(int algorithm = -7, const QString& user = "alice", QCborMap extra = {})
        {
            QCborMap params{{1, testHash()},
                            {2, QCborMap{{QStringLiteral("id"), RP_ID}, {QStringLiteral("name"), QStringLiteral("Example")}}},
                            {3, QCborMap{{QStringLiteral("id"), user.toUtf8()}, {QStringLiteral("name"), user}}},
                            {4,
                             QCborArray{QCborMap{{QStringLiteral("alg"), algorithm},
                                                 {QStringLiteral("type"), QStringLiteral("public-key")}}}}};
            for (auto it = extra.constBegin(); it != extra.constEnd(); ++it) {
                params.insert(it.key(), it.value());
            }
            start(0x01, params);
            return computer.receive();
        }

        QCborMap signInParams(const QByteArray& allowed = {}, const QCborMap& options = {})
        {
            QCborMap params{{1, RP_ID}, {2, testHash()}};
            if (!allowed.isEmpty()) {
                params.insert(3, QCborArray{descriptor(allowed)});
            }
            if (!options.isEmpty()) {
                params.insert(5, options);
            }
            return params;
        }

        Message signIn(const QByteArray& allowed = {}, const QCborMap& options = {})
        {
            start(0x02, signInParams(allowed, options));
            return computer.receive();
        }

        static QByteArray credentialId(const Message& registration)
        {
            const auto authData = registration.map()[2].toByteArray();
            return authData.size() < 55 ? QByteArray() : authData.mid(55, qFromBigEndian<quint16>(authData.constData() + 53));
        }
    };

    quint8 flags(const Message& message)
    {
        const auto authData = message.map()[2].toByteArray();
        return authData.size() < 37 ? 0 : static_cast<quint8>(authData[32]);
    }
} // namespace

void TestSecurityKey::initTestCase()
{
    QVERIFY(Crypto::init());
}

void TestSecurityKey::testPolicy()
{
    SecurityKeyPolicy::State local;
    local.sessionActive = true;
    auto remote = local;
    remote.remoteSession = true;

    SecurityKeyPolicy policy;
    policy.onSharedComputer = true;
    QVERIFY(!policy.isEnabled());
    QVERIFY(!policy.allows(local));
    QVERIFY(!policy.allows(remote));

    policy = {};
    policy.inRemoteSessions = true;
    QVERIFY(policy.isEnabled());
    QVERIFY(policy.allows(remote));
    QVERIFY(!policy.allows(local));

    policy = {};
    policy.inLocalSessions = true;
    QVERIFY(policy.isEnabled());
    QVERIFY(policy.allows(local));
    QVERIFY(!policy.allows(remote));

    policy.inRemoteSessions = true;
    for (const auto& session : {local, remote}) {
        QVERIFY(policy.allows(session));
        auto state = session;
        state.sessionActive = false;
        QVERIFY(!policy.allows(state));
        state = session;
        state.otherUsers = true;
        QVERIFY(!policy.allows(state));
        state.multiUserHost = true;
        QVERIFY(!policy.allows(state));
        state.otherUsers = false;
        QVERIFY(!policy.allows(state));
        auto shared = policy;
        shared.onSharedComputer = true;
        QVERIFY(shared.allows(state));
    }
}

void TestSecurityKey::testRejectsUnknownBusId()
{
    Fixture f(false);
    QVERIFY(f.key.busId().size() >= 30);
    QVERIFY(!f.computer.plugIn(f.key, "1-1"));
    QVERIFY(!f.key.isPluggedIn());
}

void TestSecurityKey::testOnlyOneComputer()
{
    Fixture f;
    QVERIFY(f.channel != 0);
    Computer other;
    QVERIFY(!other.plugIn(f.key, f.key.busId()));
    QVERIFY(f.key.isPluggedIn());
}

void TestSecurityKey::testBusIdIsValidOnce()
{
    Fixture f;
    QVERIFY(f.channel != 0);
    f.computer.socket.abort();
    QTRY_VERIFY(!f.key.isPluggedIn());
    Computer other;
    QVERIFY(!other.plugIn(f.key, f.key.busId()));
    QVERIFY(!f.key.isPluggedIn());
}

void TestSecurityKey::testDescriptors()
{
    Fixture f;
    QCOMPARE(f.computer.control("800600010000ff00").second.size(), 18);
    const auto configuration = f.computer.control("800600020000ff00").second;
    QCOMPARE(configuration.size(), 41);
    QCOMPARE(qFromLittleEndian<quint16>(configuration.constData() + 2), static_cast<quint16>(41));
    // FIDO usage page, and the length announced in the HID descriptor
    const auto report = f.computer.control("810600220000ff00").second;
    QVERIFY(report.startsWith(QByteArray::fromHex("06d0f1")));
    QCOMPARE(static_cast<int>(configuration[25]), report.size());
    QCOMPARE(f.computer.control("800602030904ff00").second.mid(2, 2), QByteArray("K\0", 2));
    // Unknown requests are stalled and do not end the connection
    QCOMPARE(f.computer.control("800600060000ff00").first, -32);
    QVERIFY(f.key.isPluggedIn());
}

void TestSecurityKey::testInfo()
{
    Fixture f;
    f.computer.send(f.channel, CBOR, QByteArray(1, 0x04));
    const auto info = f.computer.receive();
    QCOMPARE(info.status(), static_cast<quint8>(0));
    QCOMPARE(info.map()[1].toArray()[0].toString(), QString("FIDO_2_0"));
    QCOMPARE(info.map()[3].toByteArray().size(), 16);
    QVERIFY(info.map()[4].toMap()[QStringLiteral("rk")].toBool());
    QVERIFY(info.map()[4].toMap()[QStringLiteral("uv")].toBool());
}

void TestSecurityKey::testRegisterAndSignIn_data()
{
    QTest::addColumn<int>("algorithm");
    QTest::addColumn<QString>("padding");
    QTest::newRow("ES256") << -7 << "EMSA1(SHA-256)";
    QTest::newRow("EdDSA") << -8 << "Pure";
    QTest::newRow("RS256") << -257 << "EMSA3(SHA-256)";
}

void TestSecurityKey::testRegisterAndSignIn()
{
    QFETCH(int, algorithm);
    QFETCH(QString, padding);
    Fixture f;

    const auto registration = f.registerPasskey(algorithm);
    QCOMPARE(registration.status(), static_cast<quint8>(0));
    QCOMPARE(registration.channel, f.channel);
    QCOMPARE(f.ui.prompts.size(), 1);
    QCOMPARE(f.ui.prompts[0].action, CtapAuthenticator::Prompt::Register);
    QCOMPARE(f.ui.prompts[0].rpId, RP_ID);
    const auto id = Fixture::credentialId(registration);
    QVERIFY(!id.isEmpty());
    const auto authData = registration.map()[2].toByteArray();
    QCOMPARE(authData.left(32), QCryptographicHash::hash(RP_ID.toUtf8(), QCryptographicHash::Sha256));
    QCOMPARE(QCborValue::fromCbor(authData.mid(55 + id.size())).toMap()[3].toInteger(), static_cast<qint64>(algorithm));

    const auto signedIn = f.signIn(id);
    QCOMPARE(signedIn.status(), static_cast<quint8>(0));
    QCOMPARE(f.ui.prompts.size(), 2);
    QCOMPARE(f.ui.prompts[1].action, CtapAuthenticator::Prompt::SignIn);
    const auto response = signedIn.map();
    QCOMPARE(response[1].toMap()[QStringLiteral("id")].toByteArray(), id);
    QCOMPARE(response[4].toMap()[QStringLiteral("id")].toByteArray(), QByteArray("alice"));

    const auto pem = f.db->rootGroup()
                         ->entriesRecursive()
                         .first()
                         ->attributes()
                         ->value(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM)
                         .toUtf8();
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
    const auto data = response[2].toByteArray() + testHash();
    const auto signature = response[3].toByteArray();
    QVERIFY(verifier.verify_message(reinterpret_cast<const uint8_t*>(data.constData()),
                                    data.size(),
                                    reinterpret_cast<const uint8_t*>(signature.constData()),
                                    signature.size()));
}

void TestSecurityKey::testVerificationOnlyWhenRequested()
{
    Fixture f;
    const QCborMap verify{{QStringLiteral("uv"), true}};
    const auto registration = f.registerPasskey();
    const auto id = Fixture::credentialId(registration);
    QVERIFY(!(flags(registration) & FLAG_UV));
    QVERIFY(flags(registration) & FLAG_UP);
    QVERIFY(flags(f.registerPasskey(-7, "bob", {{7, verify}})) & FLAG_UV);

    QVERIFY(!(flags(f.signIn(id)) & FLAG_UV));
    QVERIFY(!f.ui.prompts.last().verify);
    QCOMPARE(static_cast<int>(flags(f.signIn(id, verify)) & (FLAG_UP | FLAG_UV)), FLAG_UP | FLAG_UV);
    QVERIFY(f.ui.prompts.last().verify);
}

void TestSecurityKey::testSilentCheckDoesNotConfirm()
{
    Fixture f;
    const auto id = Fixture::credentialId(f.registerPasskey());
    const auto prompts = f.ui.prompts.size();
    const auto response = f.signIn(id, {{QStringLiteral("up"), false}});
    QCOMPARE(response.status(), static_cast<quint8>(0));
    QCOMPARE(f.ui.prompts.size(), prompts);
    // Without these flags no website accepts the answer as a sign-in
    QCOMPARE(static_cast<int>(flags(response) & (FLAG_UP | FLAG_UV)), 0);
}

void TestSecurityKey::testDeclined()
{
    Fixture f;
    const auto id = Fixture::credentialId(f.registerPasskey());
    f.ui.choice = -1;
    const auto denied = f.signIn(id);
    // Not 0x27, Windows would show the prompt again and again
    QCOMPARE(denied.status(), static_cast<quint8>(0x2F));
    QCOMPARE(denied.payload.size(), 1);
    QCOMPARE(f.registerPasskey(-7, "bob").status(), static_cast<quint8>(CtapAuthenticator::UserActionTimeout));
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 1);
}

void TestSecurityKey::testChosenAccount()
{
    Fixture f;
    f.registerPasskey(-7, "alice");
    f.registerPasskey(-7, "bob");
    for (f.ui.choice = 0; f.ui.choice < 2; ++f.ui.choice) {
        const auto response = f.signIn();
        QCOMPARE(f.ui.prompts.last().accounts.size(), 2);
        QCOMPARE(QString::fromUtf8(response.map()[4].toMap()[QStringLiteral("id")].toByteArray()),
                 f.ui.prompts.last().accounts[f.ui.choice].userName);
    }
}

void TestSecurityKey::testUnknownPasskey()
{
    Fixture f;
    f.registerPasskey();
    QCOMPARE(f.signIn("unknown").status(), static_cast<quint8>(CtapAuthenticator::NoCredentials));
}

void TestSecurityKey::testAccountsAreNotRevealed()
{
    Fixture f;
    const QCborMap silent{{QStringLiteral("up"), false}};
    // The same answers with and without an account, unless the user agrees
    for (int i = 0; i < 2; ++i) {
        f.ui.choice = 0;
        auto prompts = f.ui.prompts.size();
        const auto response = f.signIn({}, silent);
        // Windows does not continue with the sign-in after an error
        QCOMPARE(response.status(), static_cast<quint8>(CtapAuthenticator::Success));
        QCOMPARE(response.map().keys(), QVector<QCborValue>({1, 2, 3}));
        QCOMPARE(static_cast<int>(flags(response) & (FLAG_UP | FLAG_UV)), 0);
        const auto id = response.map()[1].toMap()[QStringLiteral("id")].toByteArray();
        QCOMPARE(id.size(), 32);
        QCOMPARE(f.signIn(id).status(), static_cast<quint8>(CtapAuthenticator::NoCredentials));
        QVERIFY(f.signIn({}, silent).map().value(1) != response.map().value(1));
        QCOMPARE(f.ui.prompts.size(), prompts);
        f.ui.choice = -1;
        QCOMPARE(f.signIn().status(), static_cast<quint8>(CtapAuthenticator::UserActionTimeout));
        QCOMPARE(f.ui.prompts.size(), prompts + 1);
        f.ui.choice = 0;
        QCOMPARE(f.signIn().status(), static_cast<quint8>(i ? CtapAuthenticator::Success : CtapAuthenticator::NoCredentials));
        f.registerPasskey();
    }
}

void TestSecurityKey::testExcludedPasskeyNeedsConsent()
{
    Fixture f;
    const auto id = Fixture::credentialId(f.registerPasskey());
    QVERIFY(f.ui.prompts.last().existingEntry.isEmpty());
    const QCborMap exclude{{5, QCborArray{descriptor(id)}}};
    QCOMPARE(f.registerPasskey(-7, "alice", exclude).status(), static_cast<quint8>(CtapAuthenticator::CredentialExcluded));
    QCOMPARE(f.ui.prompts.last().existingEntry, QString("Example (Passkey)"));
    QVERIFY(f.ui.prompts.last().replacedEntry.isEmpty());
    f.ui.choice = -1;
    QCOMPARE(f.registerPasskey(-7, "alice", exclude).status(), static_cast<quint8>(CtapAuthenticator::UserActionTimeout));
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 1);
}

void TestSecurityKey::testOnePasskeyPerAccount()
{
    Fixture f;
    const auto oldId = Fixture::credentialId(f.registerPasskey());
    QVERIFY(f.ui.prompts.last().replacedEntry.isEmpty());
    const QCborMap exclude{{5, QCborArray{descriptor(oldId)}}};
    f.registerPasskey(-7, "alice", exclude);
    QVERIFY(f.ui.prompts.last().replacedEntry.isEmpty());
    QCOMPARE(f.signIn(oldId).status(), static_cast<quint8>(CtapAuthenticator::Success));

    const auto newId = Fixture::credentialId(f.registerPasskey());
    QVERIFY(!newId.isEmpty());
    QCOMPARE(f.ui.prompts.last().replacedEntry, QString("Example (Passkey)"));
    QCOMPARE(f.db->rootGroup()->entriesRecursive().size(), 1);
    QCOMPARE(f.signIn(newId).status(), static_cast<quint8>(CtapAuthenticator::Success));
    QCOMPARE(f.signIn(oldId).status(), static_cast<quint8>(CtapAuthenticator::NoCredentials));
}

void TestSecurityKey::testUnlocksDatabase()
{
    Fixture f;
    const auto id = Fixture::credentialId(f.registerPasskey());
    f.backend.databases.clear();
    f.start(0x02, f.signInParams(id));
    // The computer is told to wait while the dialog is open
    QCOMPARE(f.computer.receive(false).command, KEEPALIVE);
    QCOMPARE(f.backend.dialogs, 1);
    f.backend.databases << f.db;
    f.backend.dialogOpen = false;
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(0));
    QCOMPARE(f.backend.dialogs, 1);
}

void TestSecurityKey::testSilentCheckDoesNotUnlock()
{
    Fixture f;
    f.backend.databases.clear();
    QCOMPARE(f.signIn({}, {{QStringLiteral("up"), false}}).status(), static_cast<quint8>(CtapAuthenticator::Success));
    QCOMPARE(f.backend.dialogs, 0);
}

void TestSecurityKey::testUnlockCanceled()
{
    Fixture f;
    f.backend.databases.clear();
    f.start(0x02, f.signInParams());
    QCOMPARE(f.computer.receive(false).command, KEEPALIVE);
    f.backend.dialogOpen = false;
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(CtapAuthenticator::UserActionTimeout));
}

void TestSecurityKey::testCancel()
{
    Fixture f;
    f.registerPasskey();
    f.ui.wait = true;
    f.start(0x02, f.signInParams());
    QTRY_VERIFY(f.ui.pending);
    f.computer.send(f.channel, CANCEL, {});
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(CtapAuthenticator::KeepaliveCancel));
    QCOMPARE(f.ui.canceled, 1);

    // A late answer to the old prompt must not confirm the next request
    const auto late = f.ui.pending;
    f.start(0x02, f.signInParams());
    QTRY_COMPARE(f.ui.prompts.size(), 3);
    late(0);
    f.ui.pending(-1);
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(CtapAuthenticator::UserActionTimeout));
}

void TestSecurityKey::testRequestWhileSaving()
{
    Fixture f;
    QHash<quint64, quint8> statuses;
    connect(&f.authenticator, &CtapAuthenticator::finished, this, [&](quint64 id, const QByteArray& response) {
        QVERIFY(!statuses.contains(id));
        statuses.insert(id, static_cast<quint8>(response[0]));
    });
    constexpr quint64 other = 1000;
    f.backend.whileSaving = [&] { f.authenticator.request(other, QByteArray(1, 0x04)); };
    QCOMPARE(f.registerPasskey().status(), static_cast<quint8>(CtapAuthenticator::Success));
    QCOMPARE(statuses.size(), 2);
    QCOMPARE(statuses.value(other), static_cast<quint8>(CtapAuthenticator::ChannelBusy));
}

void TestSecurityKey::testUnplugClosesPrompt()
{
    Fixture f;
    f.registerPasskey();
    f.ui.wait = true;
    f.start(0x02, f.signInParams());
    QTRY_VERIFY(f.ui.pending);
    f.computer.socket.abort();
    QTRY_COMPARE(f.ui.canceled, 1);
    QVERIFY(!f.key.isPluggedIn());
}

void TestSecurityKey::testWrongSequence()
{
    Fixture f;
    f.computer.sendReport(big(f.channel) + char(CBOR | 0x80) + big<quint16>(200) + QByteArray(57, 'x'));
    f.computer.sendReport(big(f.channel) + char(1) + QByteArray(59, 'x'));
    const auto response = f.computer.receive();
    QCOMPARE(response.command, ERROR_REPLY);
    QCOMPARE(response.status(), static_cast<quint8>(0x04));
}

void TestSecurityKey::testBusy()
{
    Fixture f;
    f.registerPasskey();
    f.ui.wait = true;
    const auto otherChannel = f.computer.openChannel();
    QVERIFY(otherChannel != 0 && otherChannel != f.channel);
    f.start(0x02, f.signInParams());
    QTRY_VERIFY(f.ui.pending);
    f.computer.send(otherChannel, CBOR, QByteArray(1, 0x04));
    const auto response = f.computer.receive();
    QCOMPARE(response.channel, otherChannel);
    QCOMPARE(response.command, ERROR_REPLY);
    QCOMPARE(response.status(), static_cast<quint8>(0x06));

    // Another program must not be able to cancel the request
    f.computer.send(otherChannel, CANCEL, {});
    f.ui.pending(0);
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(0));
}

void TestSecurityKey::testRespondsWhileBusy()
{
    Fixture f;
    f.registerPasskey();
    f.ui.wait = true;
    f.start(0x02, f.signInParams());
    // Reads without an event loop, so the authenticator is as busy as with a slow user interface.
    // Windows gives up after a second.
    auto& socket = f.computer.socket;
    for (int i = 0; i < 3; ++i) {
        f.computer.submit(1, 1, 64, {}, {});
        while (socket.bytesAvailable() < 48 + 64) {
            QVERIFY(socket.waitForReadyRead(900));
        }
        QCOMPARE(static_cast<quint8>(socket.read(48 + 64)[48 + 4]), static_cast<quint8>(KEEPALIVE | 0x80));
    }
    QTRY_VERIFY(f.ui.pending);
    f.ui.pending(0);
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(0));
}

void TestSecurityKey::testInvalidRequests()
{
    Fixture f;
    f.computer.send(f.channel, CBOR, QByteArray::fromHex("02ff"));
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(CtapAuthenticator::InvalidCbor));
    f.start(0x02, {{1, RP_ID}, {2, QByteArray("short")}});
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(CtapAuthenticator::MissingParameter));
    f.start(0x07, {});
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(CtapAuthenticator::NotAllowed));
    QCOMPARE(f.registerPasskey(-50).status(), static_cast<quint8>(CtapAuthenticator::UnsupportedAlgorithm));
    f.computer.send(f.channel + 100, CBOR, QByteArray(1, 0x04));
    QCOMPARE(f.computer.receive().status(), static_cast<quint8>(0x0B));
    QVERIFY(f.ui.prompts.isEmpty());
}
