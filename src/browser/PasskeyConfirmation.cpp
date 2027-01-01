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

#include "PasskeyConfirmation.h"

#include "ForegroundDialog.h"
#include "core/Database.h"
#include "core/Group.h"
#include "gui/PasswordWidget.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QKeyEvent>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

#include <chrono>

namespace
{
    using namespace std::chrono_literals;

    constexpr auto VERIFICATION_LIFETIME = 5min;
    constexpr int MAX_PASSWORD_ATTEMPTS = 3;
    constexpr int MAX_NAME_LENGTH = 64;
    // The prompt takes the keyboard focus, keys meant for another window must not confirm it
    constexpr auto CONFIRM_DELAY = 1s;
} // namespace

PasskeyConfirmation::PasskeyConfirmation(PasskeyProviderHandler::Backend& backend, QObject* parent)
    : QObject(parent)
    , m_backend(backend)
{
}

PasskeyConfirmation::~PasskeyConfirmation()
{
    if (m_dialog) {
        m_dialog->disconnect(this);
        delete m_dialog.data();
    }
}

void PasskeyConfirmation::setVerified(const QSharedPointer<Database>& db)
{
    m_verified[db->rootGroup()->uuidToHex()].setRemainingTime(VERIFICATION_LIFETIME);
}

void PasskeyConfirmation::clearVerified()
{
    m_verified.clear();
}

QSharedPointer<Database> PasskeyConfirmation::findDatabase(const QString& databaseId) const
{
    for (const auto& db : m_backend.openDatabases()) {
        if (db->rootGroup()->uuidToHex() == databaseId) {
            return db;
        }
    }
    return {};
}

PasskeyConfirmation::Verification PasskeyConfirmation::neededVerification(const PasskeyPrompt& prompt, int account) const
{
    if (!prompt.verify || prompt.accounts.isEmpty()) {
        return Verification::Done;
    }
    const auto databaseId = prompt.accounts[account].databaseId;
    const auto verified = m_verified.constFind(databaseId);
    if (verified != m_verified.constEnd() && !verified->hasExpired()) {
        return Verification::Done;
    }
    const auto db = findDatabase(databaseId);
    return db && db->key() && db->key()->getKey(PasswordKey::UUID) ? Verification::Password : Verification::Unlock;
}

bool PasskeyConfirmation::checkPassword(const QString& databaseId, const QString& password)
{
    const auto db = findDatabase(databaseId);
    const auto key = db && db->key() ? db->key()->getKey(PasswordKey::UUID) : QSharedPointer<Key>();
    if (!key || PasswordKey(password).rawKey() != key->rawKey()) {
        return false;
    }
    setVerified(db);
    return true;
}

// Somebody who is still typing did not read the prompt, so wait until no key was pressed for a while
bool PasskeyConfirmation::eventFilter(QObject* object, QEvent* event)
{
    const auto* widget = qobject_cast<QWidget*>(object);
    if (event->type() != QEvent::KeyPress || !widget || !m_dialog || widget->window() != m_dialog
        || m_tooEarly.hasExpired() || (m_password && m_password->isVisible())
        || static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape) {
        return QObject::eventFilter(object, event);
    }
    m_tooEarly.setRemainingTime(CONFIRM_DELAY);
    return true;
}

void PasskeyConfirmation::ask(const PasskeyPrompt& prompt, std::function<void(int)> done)
{
    cancel();
    auto* dialog = new QDialog();
    m_dialog = dialog;
    dialog->setObjectName("passkeyPrompt");
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setMinimumWidth(420);
    dialog->setWindowTitle(tr("KeePassXC - Passkey"));
    dialog->setWindowFlags(dialog->windowFlags() | Qt::WindowStaysOnTopHint);
    auto* layout = new QVBoxLayout(dialog);

    // Names come from the website, so never show them as formatted text
    const auto addText = [&](const QString& text) {
        auto* label = new QLabel(text, dialog);
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        layout->addWidget(label);
        return label;
    };

    QString action;
    switch (prompt.action) {
    case PasskeyPrompt::SignIn:
        action = tr("Sign in");
        addText(tr("Sign in to %1 with a passkey?").arg(prompt.rpId));
        break;
    case PasskeyPrompt::Register:
        if (prompt.existingEntry.isEmpty()) {
            action = tr("Save passkey");
            addText(tr("Save a new passkey for %1?").arg(prompt.rpId));
        } else {
            action = tr("Continue");
            addText(tr("You already have a passkey for %1.").arg(prompt.rpId));
            addText(tr("It is in the entry %1. No new passkey will be saved.")
                        .arg(prompt.existingEntry.simplified().left(MAX_NAME_LENGTH)));
        }
        break;
    case PasskeyPrompt::SelectKey:
        action = tr("Use KeePassXC");
        addText(tr("Use KeePassXC as the security key?"));
        break;
    }

    if (prompt.otherUsers) {
        addText(tr("Other users are signed in to this computer. Only continue if you started this yourself."));
    }

    if (!prompt.replacedEntry.isEmpty()) {
        addText(tr("This replaces the passkey in the entry %1.").arg(prompt.replacedEntry.simplified().left(MAX_NAME_LENGTH)));
    }

    const auto describe = [](const PasskeyPrompt::Account& account) {
        return tr("%1 (database: %2)")
            .arg(account.userName.simplified().left(MAX_NAME_LENGTH), account.databaseName);
    };
    QComboBox* selection = nullptr;
    if (prompt.accounts.size() > 1) {
        selection = new QComboBox(dialog);
        for (const auto& account : prompt.accounts) {
            selection->addItem(describe(account));
        }
        layout->addWidget(selection);
    } else if (!prompt.accounts.isEmpty()) {
        addText(describe(prompt.accounts.first()));
    }
    const auto selected = [selection] { return selection ? selection->currentIndex() : 0; };
    const auto verification = [this, prompt, selected] { return neededVerification(prompt, selected()); };

    auto* passwordLabel = addText(tr("Enter the password of the database to confirm:"));
    auto* password = new PasswordWidget(dialog);
    password->setQualityVisible(false);
    m_password = password;
    layout->addWidget(password);
    auto* error = addText(tr("Wrong password, please try again."));
    error->hide();
    auto* unlockLabel = addText(tr("This database has no password to confirm with. "
                                   "Cancel, lock the database, and try again."));
    const auto showVerification = [dialog, passwordLabel, password, unlockLabel, verification] {
        const auto needed = verification();
        passwordLabel->setVisible(needed == Verification::Password);
        password->setVisible(needed == Verification::Password);
        unlockLabel->setVisible(needed == Verification::Unlock);
        if (needed == Verification::Password) {
            password->setFocus();
        }
        dialog->adjustSize();
    };
    if (selection) {
        connect(selection, &QComboBox::currentIndexChanged, dialog, showVerification);
    }

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, dialog);
    auto* confirm = buttons->addButton(action, QDialogButtonBox::AcceptRole);
    confirm->setDefault(true);
    confirm->setFocus();
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    connect(buttons,
            &QDialogButtonBox::accepted,
            dialog,
            [this,
             dialog,
             prompt,
             selected,
             password,
             error,
             verification,
             showVerification,
             attempts = 0]() mutable {
                // A disabled button would pass the keyboard focus on to the one for canceling
                if (!m_tooEarly.hasExpired()) {
                    return;
                }
                const auto needed = verification();
                if (needed == Verification::Unlock || (needed == Verification::Password && password->isHidden())) {
                    // The last verification expired while the prompt was open
                    showVerification();
                    return;
                }
                if (needed == Verification::Password
                    && !checkPassword(prompt.accounts[selected()].databaseId, password->text())) {
                    password->clear();
                    password->setFocus();
                    error->show();
                    dialog->adjustSize();
                    if (++attempts >= MAX_PASSWORD_ATTEMPTS) {
                        dialog->reject();
                    }
                    return;
                }
                dialog->accept();
            });
    connect(dialog, &QDialog::finished, this, [this, done = std::move(done), selected](int result) {
        qApp->removeEventFilter(this);
        // Deleted later, but it must not be answered twice
        m_dialog.clear();
        done(result == QDialog::Accepted ? selected() : -1);
    });

    showVerification();
    // Keys can go to every widget of the dialog
    qApp->installEventFilter(this);
    m_tooEarly = QDeadlineTimer(QDeadlineTimer::Forever);
    dialog->show();
#ifdef Q_OS_WIN
    raiseForegroundDialog(dialog);
#endif
    m_tooEarly.setRemainingTime(CONFIRM_DELAY);
}

void PasskeyConfirmation::cancel()
{
    if (m_dialog) {
        m_dialog->reject();
    }
}
