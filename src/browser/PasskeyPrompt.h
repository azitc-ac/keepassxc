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

#ifndef KEEPASSXC_PASSKEYPROMPT_H
#define KEEPASSXC_PASSKEYPROMPT_H

#include <QList>
#include <QString>

#include <functional>

/**
 * A question the user has to answer before a passkey is used or created.
 */
struct PasskeyPrompt
{
    struct Account
    {
        QString credentialId;
        QString userName;
        QString databaseId;
        QString databaseName;
    };

    enum Action
    {
        SignIn,
        Register,
        SelectKey
    };

    class Ui
    {
    public:
        virtual ~Ui() = default;
        // Calls done with the index of the chosen account, or -1 if the user declined
        virtual void ask(const PasskeyPrompt& prompt, std::function<void(int)> done) = 0;
        // Closes the prompt as if the user had declined
        virtual void cancel() = 0;
    };

    Action action = SelectKey;
    QString rpId;
    // The passkeys to choose from, or the single account to register
    QList<Account> accounts;
    // The website asked for user verification, not only for a click
    bool verify = false;
    // Other users of this computer could have sent the request
    bool otherUsers = false;
    // Title of the entry whose passkey would be replaced
    QString replacedEntry;
    // Title of the entry with a passkey that the website already knows, nothing is saved then
    QString existingEntry;
};

#endif // KEEPASSXC_PASSKEYPROMPT_H
