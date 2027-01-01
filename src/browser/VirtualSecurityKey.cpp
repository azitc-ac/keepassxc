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

#include "core/Database.h"

#include <QFileInfo>
#include <QProcess>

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
        bool others = false;
    };

    bool hasUser(const WTS_SESSION_INFOW& session)
    {
        const auto state = session.State;
        if (session.SessionId == 0 || state == WTSListen || state == WTSReset || state == WTSDown || state == WTSInit) {
            return false;
        }
        PWSTR name = nullptr;
        DWORD bytes = 0;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session.SessionId, WTSUserName, &name, &bytes)) {
            // Rather too careful than offering the key to somebody else
            return state == WTSActive || state == WTSDisconnected;
        }
        const auto result = name && *name;
        WTSFreeMemory(name);
        return result;
    }

    // Programs of other users keep running in disconnected sessions, so these count as well
    Sessions currentSessions()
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
            if (sessions[i].SessionId == ownSession) {
                result.ownActive = sessions[i].State == WTSActive;
            } else if (hasUser(sessions[i])) {
                result.others = true;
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
    , m_confirmation(backend)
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
    const auto sessions = currentSessions();
    return sessions.ownActive && (m_sharedComputer || (!sessions.others && !isMultiUserHost()));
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
        m_confirmation.clearVerified();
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
    m_confirmation.setVerified(db);
}

void VirtualSecurityKey::databaseLocked()
{
    m_confirmation.clearVerified();
}

void VirtualSecurityKey::ask(const PasskeyPrompt& prompt, std::function<void(int)> done)
{
    auto warned = prompt;
    warned.otherUsers = currentSessions().others;
    m_confirmation.ask(warned, std::move(done));
}

void VirtualSecurityKey::cancel()
{
    m_confirmation.cancel();
}
