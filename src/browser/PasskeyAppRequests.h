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

#ifndef KEEPASSXC_PASSKEYAPPREQUESTS_H
#define KEEPASSXC_PASSKEYAPPREQUESTS_H

#include "PasskeyPrompt.h"
#include "PasskeyProviderHandler.h"

/**
 * Answers the passkey provider app, but asks the user before a passkey is used or created.
 *
 * The app asks as well, and Windows Hello verifies the user there. That is not enough: every program of the same user
 * can run with the identity of the app and send requests without showing anything.
 */
class PasskeyAppRequests
{
public:
    using Respond = std::function<void(const QJsonObject&)>;

    PasskeyAppRequests(PasskeyProviderHandler::Backend& backend, PasskeyPrompt::Ui& ui);

    // Calls respond exactly once, possibly later
    void handle(const QJsonObject& request, Respond respond);
    // Closes the open prompt, its request is declined
    void cancel();
    // The user does not want to use the app anymore: it is told that there are no passkeys and gets nothing else
    void setRetired(bool retired);

private:
    void signIn(const QJsonObject& request, Respond respond);
    void create(const QJsonObject& request, Respond respond);
    void ask(const PasskeyPrompt& prompt, const QString& type, Respond respond, std::function<QJsonObject(int)> accepted);

    PasskeyProviderHandler m_handler;
    PasskeyPrompt::Ui& m_ui;
    bool m_retired = false;

    Q_DISABLE_COPY(PasskeyAppRequests);
};

#endif // KEEPASSXC_PASSKEYAPPREQUESTS_H
