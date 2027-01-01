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

#include "TestPasskeyConfirmation.h"

#include "browser/PasskeyAppRequests.h"
#include "browser/PasskeyConfirmation.h"
#include "core/Config.h"
#include "core/Database.h"
#include "core/Group.h"
#include "crypto/Crypto.h"
#include "gui/Application.h"
#include "gui/PasswordWidget.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCryptographicHash>
#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTest>

#ifdef Q_OS_WIN
#undef NOMINMAX
#define NOMINMAX
#include <windows.h>
#endif

// The widgets need the theme of the real application
int main(int argc, char* argv[])
{
    Application app(argc, argv);
    app.setApplicationName("KeePassXC");
    app.setQuitOnLastWindowClosed(false);
    app.applyTheme();
    TestPasskeyConfirmation tc;
    QTEST_SET_MAIN_SOURCE_PATH
    return QTest::qExec(&tc, argc, argv);
}

namespace
{
    constexpr int WAIT_MS = 1200;

    class FakeBackend : public PasskeyProviderHandler::Backend
    {
    public:
        QList<QSharedPointer<Database>> databases;

        QList<QSharedPointer<Database>> openDatabases() override
        {
            return databases;
        }
        bool requestUnlock(bool) override
        {
            return false;
        }
        bool saveDatabase(const QSharedPointer<Database>&) override
        {
            return true;
        }
    };

    struct Fixture
    {
        FakeBackend backend;
        PasskeyConfirmation confirmation{backend};
        QSharedPointer<Database> db = QSharedPointer<Database>::create();
        QList<int> answers;

        Fixture()
        {
            backend.databases << db;
        }

        void ask(bool verify = false)
        {
            PasskeyPrompt prompt;
            prompt.action = PasskeyPrompt::SignIn;
            prompt.rpId = "example.com";
            prompt.accounts << PasskeyPrompt::Account{"id", "alice", db->rootGroup()->uuidToHex(), "db"};
            prompt.verify = verify;
            confirmation.ask(prompt, [this](int choice) { answers << choice; });
        }
    };

    QDialog* openPrompt()
    {
        for (auto* widget : QApplication::topLevelWidgets()) {
            if (widget->objectName() == "passkeyPrompt" && widget->isVisible()) {
                return qobject_cast<QDialog*>(widget);
            }
        }
        return nullptr;
    }

    QPushButton* confirmButton()
    {
        auto* dialog = openPrompt();
        for (auto* button : dialog ? dialog->findChildren<QPushButton*>() : QList<QPushButton*>()) {
            if (button->isDefault()) {
                return button;
            }
        }
        return nullptr;
    }

    PasswordWidget* passwordField()
    {
        auto* dialog = openPrompt();
        return dialog ? dialog->findChild<PasswordWidget*>() : nullptr;
    }
} // namespace

void TestPasskeyConfirmation::initTestCase()
{
    QVERIFY(Crypto::init());
    // Not the settings of the user
    static QTemporaryDir dir;
    QVERIFY(dir.isValid());
    Config::createConfigFromFile(dir.filePath("roaming.ini"), dir.filePath("local.ini"));
}

void TestPasskeyConfirmation::testConfirm()
{
    Fixture f;
    f.ask();
    QVERIFY(confirmButton());
    QTest::qWait(WAIT_MS);
    QVERIFY(f.answers.isEmpty());
    QTest::keyClick(confirmButton(), Qt::Key_Return);
    QCOMPARE(f.answers, QList<int>{0});
    QVERIFY(!openPrompt());

    f.ask();
    QTest::keyClick(openPrompt(), Qt::Key_Escape);
    QCOMPARE(f.answers, (QList<int>{0, -1}));
}

void TestPasskeyConfirmation::testExistingPasskey()
{
    Fixture f;
    PasskeyPrompt prompt;
    prompt.action = PasskeyPrompt::Register;
    prompt.rpId = "example.com";
    prompt.accounts << PasskeyPrompt::Account{"", "alice", f.db->rootGroup()->uuidToHex(), "db"};
    const auto shownText = [&] {
        f.confirmation.ask(prompt, [](int) {});
        QStringList texts;
        for (const auto* label : openPrompt()->findChildren<QLabel*>()) {
            texts << label->text();
        }
        return texts.join('\n');
    };

    QVERIFY(shownText().contains("Save a new passkey for example.com?"));
    QCOMPARE(confirmButton()->text(), QString("Save passkey"));

    prompt.existingEntry = "My <b>entry</b>";
    const auto text = shownText();
    QVERIFY(text.contains("It is in the entry My <b>entry</b>. No new passkey will be saved."));
    QVERIFY(!text.contains("Save a new passkey"));
    QCOMPARE(confirmButton()->text(), QString("Continue"));
    f.confirmation.cancel();
}

void TestPasskeyConfirmation::testStaysOnTop()
{
#ifdef Q_OS_WIN
    Fixture f;
    f.ask();
    const auto window = reinterpret_cast<HWND>(openPrompt()->winId());
    QVERIFY(GetWindowLongPtrW(window, GWL_EXSTYLE) & WS_EX_TOPMOST);
#else
    QSKIP("Windows only");
#endif
}

void TestPasskeyConfirmation::testTypingDoesNotConfirm()
{
    Fixture f;
    f.ask();
    // Longer than the delay in total, but without a pause
    for (int i = 0; i < 8; ++i) {
        QVERIFY(confirmButton());
        QTest::keyClick(confirmButton(), i % 2 ? Qt::Key_Space : Qt::Key_Return);
        QVERIFY(f.answers.isEmpty());
        QTest::qWait(300);
    }
    QTest::qWait(WAIT_MS);
    QTest::keyClick(confirmButton(), Qt::Key_Return);
    QCOMPARE(f.answers, QList<int>{0});
}

void TestPasskeyConfirmation::testVerification()
{
    Fixture f;
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create("secret"));
    QVERIFY(f.db->setKey(key));

    f.ask(true);
    QVERIFY(passwordField()->isVisible());
    QTest::qWait(WAIT_MS);
    passwordField()->setText("wrong");
    confirmButton()->click();
    QVERIFY(f.answers.isEmpty());
    passwordField()->setText("secret");
    confirmButton()->click();
    QCOMPARE(f.answers, QList<int>{0});

    // Not asked again right away, but after the database was locked
    f.ask(true);
    QVERIFY(!passwordField()->isVisible());
    f.confirmation.clearVerified();
    f.ask(true);
    QVERIFY(passwordField()->isVisible());
}

void TestPasskeyConfirmation::testNoPassword()
{
    Fixture f;
    f.ask(true);
    QVERIFY(!passwordField()->isVisible());
    QTest::qWait(WAIT_MS);
    confirmButton()->click();
    QVERIFY(f.answers.isEmpty());

    f.confirmation.setVerified(f.db);
    confirmButton()->click();
    QCOMPARE(f.answers, QList<int>{0});
}

void TestPasskeyConfirmation::testNewPromptDeclinesOldOne()
{
    Fixture f;
    f.ask();
    f.ask();
    QCOMPARE(f.answers, QList<int>{-1});
    f.confirmation.cancel();
    f.confirmation.cancel();
    QCOMPARE(f.answers, (QList<int>{-1, -1}));
}

void TestPasskeyConfirmation::testAppNeedsConfirmation()
{
    Fixture f;
    PasskeyProviderHandler handler(f.backend);
    const auto id = handler.handle({{"type", "make_credential"},
                                    {"rpId", "example.com"},
                                    {"userId", "dXNlcg"},
                                    {"userName", "alice"},
                                    {"pubKeyCredParams", QJsonArray{-7}}})["credentialId"]
                        .toString();
    QVERIFY(!id.isEmpty());

    PasskeyAppRequests app(f.backend, f.confirmation);
    const auto hash = QCryptographicHash::hash("client data", QCryptographicHash::Sha256);
    QList<QJsonObject> responses;
    const auto signIn = [&] {
        app.handle({{"type", "get_assertion"},
                    {"rpId", "example.com"},
                    {"clientDataHash", QString::fromLatin1(hash.toBase64())},
                    {"userPresent", true}},
                   [&](const QJsonObject& response) { responses << response; });
    };
    signIn();
    QVERIFY(openPrompt());
    QVERIFY(responses.isEmpty());
    openPrompt()->reject();
    QCOMPARE(responses.size(), 1);
    QVERIFY(!responses[0].contains("signature"));

    signIn();
    QTest::qWait(WAIT_MS);
    confirmButton()->click();
    QCOMPARE(responses.size(), 2);
    QCOMPARE(responses[1]["credentialId"].toString(), id);
    QVERIFY(!responses[1]["signature"].toString().isEmpty());
}
