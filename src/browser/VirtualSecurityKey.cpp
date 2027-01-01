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

#include "VirtualSecurityKey.h"

#include "ForegroundDialog.h"
#include "core/Database.h"
#include "core/Group.h"
#include "gui/PasswordWidget.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QLabel>
#include <QProcess>
#include <QPushButton>
#include <QVBoxLayout>

#include <chrono>

#undef NOMINMAX
#define NOMINMAX
#include <windows.h>

#include <objbase.h>
#include <shlobj.h>
#include <wtsapi32.h>

namespace
{
    using namespace std::chrono_literals;

    constexpr auto UPDATE_INTERVAL = 2s;
    constexpr auto RETRY_DELAY = 30s;
    constexpr auto VERIFICATION_LIFETIME = 5min;
    constexpr int MAX_PASSWORD_ATTEMPTS = 3;
    constexpr int MAX_NAME_LENGTH = 64;
    // The prompt takes the keyboard focus, keys meant for another window must not confirm it
    constexpr auto CONFIRM_DELAY = 700ms;

    QString usbIpExecutable()
    {
        // Not from the environment, other programs could have changed it
        PWSTR folder = nullptr;
        QString path;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &folder))) {
            path = QString::fromWCharArray(folder) + QStringLiteral("\\USBip\\usbip.exe");
        }
        CoTaskMemFree(folder);
        return QFileInfo(path).isFile() ? path : QString();
    }

    // USB devices belong to the whole computer. With several users at once, others could use the key.
    bool isMultiUserHost()
    {
        OSVERSIONINFOEXW version = {};
        version.dwOSVersionInfoSize = sizeof(version);
        version.wSuiteMask = VER_SUITE_SINGLEUSERTS;
        const auto condition = VerSetConditionMask(0, VER_SUITENAME, VER_OR);
        return !VerifyVersionInfoW(&version, VER_SUITENAME, condition);
    }

    struct Sessions
    {
        bool ownActive = false;
        bool othersActive = false;
    };

    // A server lets two administrators work at the same time, and after a disconnect somebody else can sign in while
    // this program keeps running
    Sessions activeSessions()
    {
        Sessions result;
        DWORD ownSession = 0;
        PWTS_SESSION_INFOW sessions = nullptr;
        DWORD count = 0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &ownSession)
            || !WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) {
            return result;
        }
        for (DWORD i = 0; i < count; ++i) {
            if (sessions[i].State == WTSActive) {
                (sessions[i].SessionId == ownSession ? result.ownActive : result.othersActive) = true;
            }
        }
        WTSFreeMemory(sessions);
        return result;
    }

    bool isRemoteSession()
    {
        return GetSystemMetrics(SM_REMOTESESSION) != 0;
    }
} // namespace

VirtualSecurityKey::VirtualSecurityKey(PasskeyProviderHandler::Backend& backend, QObject* parent)
    : QObject(parent)
    , m_backend(backend)
    , m_authenticator(backend, *this)
{
    m_updateTimer.setInterval(UPDATE_INTERVAL);
    connect(&m_updateTimer, &QTimer::timeout, this, &VirtualSecurityKey::update);
}

VirtualSecurityKey::~VirtualSecurityKey()
{
    setEnabled(false);
}

bool VirtualSecurityKey::isDriverInstalled()
{
    return !usbIpExecutable().isEmpty();
}

void VirtualSecurityKey::setEnabled(bool enabled, bool sharedComputer)
{
    if (enabled && !m_enabled && !sharedComputer && isMultiUserHost()) {
        qWarning("Virtual security key: not plugged in, other users of this computer could send requests to it");
    }
    m_enabled = enabled;
    m_sharedComputer = sharedComputer;
    if (enabled) {
        // A session changes between local and remote while the program is running
        m_updateTimer.start();
    } else {
        m_updateTimer.stop();
    }
    update();
}

bool VirtualSecurityKey::isAllowed() const
{
    if (!m_enabled || !isRemoteSession()) {
        return false;
    }
    // Nobody can see the prompt in a disconnected session
    const auto sessions = activeSessions();
    return sessions.ownActive && (m_sharedComputer || (!sessions.othersActive && !isMultiUserHost()));
}

void VirtualSecurityKey::update()
{
    if (!isAllowed()) {
        unplug();
        m_retry = {};
    } else if (!(m_device && m_device->isPluggedIn()) && !m_process && m_retry.hasExpired()) {
        plugIn();
    }
}

void VirtualSecurityKey::unplug()
{
    if (m_device) {
        m_device.reset();
        m_authenticator.cancel();
    }
}

void VirtualSecurityKey::plugIn()
{
    const auto program = usbIpExecutable();
    m_retry.setRemainingTime(RETRY_DELAY);
    if (program.isEmpty()) {
        return;
    }
    // Start over with a new bus ID
    unplug();
    m_device.reset(new SecurityKeyDevice());
    if (!m_device->isListening()) {
        return;
    }
    connect(m_device.data(), &SecurityKeyDevice::requestReceived, &m_authenticator, &CtapAuthenticator::request);
    connect(m_device.data(), &SecurityKeyDevice::requestCanceled, &m_authenticator, &CtapAuthenticator::cancel);
    connect(&m_authenticator, &CtapAuthenticator::finished, m_device.data(), &SecurityKeyDevice::respond);
    auto* process = new QProcess(this);
    m_process = process;
    connect(process, &QProcess::finished, process, [process](int exitCode) {
        if (exitCode != 0) {
            qWarning("Virtual security key: %s", process->readAllStandardError().constData());
        }
        process->deleteLater();
    });
    connect(process, &QProcess::errorOccurred, process, [process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            qWarning("Virtual security key: %s", qPrintable(process->errorString()));
            process->deleteLater();
        }
    });
    process->start(program,
                   {"--tcp-port",
                    QString::number(m_device->port()),
                    "attach",
                    "--once",
                    "--remote",
                    "127.0.0.1",
                    "--bus-id",
                    m_device->busId()});
}

void VirtualSecurityKey::databaseUnlocked(const QSharedPointer<Database>& db)
{
    m_verified[db->rootGroup()->uuidToHex()].setRemainingTime(VERIFICATION_LIFETIME);
}

QSharedPointer<Database> VirtualSecurityKey::findDatabase(const QString& databaseId)
{
    for (const auto& db : m_backend.openDatabases()) {
        if (db->rootGroup()->uuidToHex() == databaseId) {
            return db;
        }
    }
    return {};
}

bool VirtualSecurityKey::needsPassword(const CtapAuthenticator::Prompt& prompt, const QString& databaseId)
{
    const auto verified = m_verified.constFind(databaseId);
    if (!prompt.verify || (verified != m_verified.constEnd() && !verified->hasExpired())) {
        return false;
    }
    // Databases that only use a key file or a hardware key are verified by unlocking them
    const auto db = findDatabase(databaseId);
    return db && db->key() && db->key()->getKey(PasswordKey::UUID);
}

bool VirtualSecurityKey::checkPassword(const QString& databaseId, const QString& password)
{
    const auto db = findDatabase(databaseId);
    const auto key = db && db->key() ? db->key()->getKey(PasswordKey::UUID) : QSharedPointer<Key>();
    if (!key || PasswordKey(password).rawKey() != key->rawKey()) {
        return false;
    }
    databaseUnlocked(db);
    return true;
}

void VirtualSecurityKey::ask(const CtapAuthenticator::Prompt& prompt, std::function<void(int)> done)
{
    auto* dialog = new QDialog();
    m_dialog = dialog;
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
    case CtapAuthenticator::Prompt::SignIn:
        action = tr("Sign in");
        addText(tr("Sign in to %1 with a passkey?").arg(prompt.rpId));
        break;
    case CtapAuthenticator::Prompt::Register:
        action = tr("Save passkey");
        addText(tr("Save a new passkey for %1?").arg(prompt.rpId));
        break;
    case CtapAuthenticator::Prompt::SelectKey:
        action = tr("Use KeePassXC");
        addText(tr("Use KeePassXC as the security key?"));
        break;
    }

    if (m_sharedComputer && activeSessions().othersActive) {
        addText(tr("Other users are signed in to this computer. Only continue if you started this yourself."));
    }

    const auto describe = [](const CtapAuthenticator::Account& account) {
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
    const auto needsPasswordNow = [this, prompt, selected] {
        return !prompt.accounts.isEmpty() && needsPassword(prompt, prompt.accounts[selected()].databaseId);
    };

    auto* passwordLabel = addText(tr("Enter the password of the database to confirm:"));
    auto* password = new PasswordWidget(dialog);
    password->setQualityVisible(false);
    layout->addWidget(password);
    auto* error = addText(tr("Wrong password, please try again."));
    error->hide();
    const auto showPassword = [dialog, passwordLabel, password, needsPasswordNow] {
        const auto visible = needsPasswordNow();
        passwordLabel->setVisible(visible);
        password->setVisible(visible);
        if (visible) {
            password->setFocus();
        }
        dialog->adjustSize();
    };
    if (selection) {
        connect(selection, &QComboBox::currentIndexChanged, dialog, showPassword);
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
             needsPasswordNow,
             showPassword,
             attempts = 0]() mutable {
                // A disabled button would pass the keyboard focus on to the one for canceling
                if (!m_tooEarly.hasExpired()) {
                    return;
                }
                if (needsPasswordNow() && password->isHidden()) {
                    // The last verification expired while the prompt was open
                    showPassword();
                    return;
                }
                if (needsPasswordNow() && !checkPassword(prompt.accounts[selected()].databaseId, password->text())) {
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
    connect(dialog, &QDialog::finished, this, [done = std::move(done), selected](int result) {
        done(result == QDialog::Accepted ? selected() : -1);
    });

    showPassword();
    m_tooEarly = QDeadlineTimer(QDeadlineTimer::Forever);
    dialog->show();
    raiseForegroundDialog(dialog);
    m_tooEarly.setRemainingTime(CONFIRM_DELAY);
}

void VirtualSecurityKey::cancel()
{
    if (m_dialog) {
        m_dialog->reject();
    }
}
