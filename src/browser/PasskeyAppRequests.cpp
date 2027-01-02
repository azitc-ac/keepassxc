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

#include "PasskeyAppRequests.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"

#include <QJsonArray>

namespace
{
    QJsonObject declined(const QString& type)
    {
        return {{"type", type}, {"errorCode", "internal_error"}, {"errorMessage", "Declined in KeePassXC"}};
    }
} // namespace

PasskeyAppRequests::PasskeyAppRequests(PasskeyProviderHandler::Backend& backend, PasskeyPrompt::Ui& ui)
    : m_handler(backend)
    , m_ui(ui)
{
}

void PasskeyAppRequests::handle(const QJsonObject& request, Respond respond)
{
    const auto type = request["type"].toString();
    if (m_retired && type == "get_credentials") {
        respond({{"type", type}, {"credentials", QJsonArray()}});
    } else if (m_retired && type == "ping") {
        // A locked database must not keep the app from clearing its list
        auto response = m_handler.handle(request);
        response["status"] = "ready";
        respond(response);
    } else if (m_retired) {
        respond(declined(type));
    } else if (type == "get_assertion") {
        signIn(request, std::move(respond));
    } else if (type == "make_credential") {
        create(request, std::move(respond));
    } else {
        respond(m_handler.handle(request));
    }
}

void PasskeyAppRequests::cancel()
{
    m_ui.cancel();
}

void PasskeyAppRequests::setRetired(bool retired)
{
    m_retired = retired;
}

void PasskeyAppRequests::signIn(const QJsonObject& request, Respond respond)
{
    PasskeyPrompt prompt;
    prompt.action = PasskeyPrompt::SignIn;
    prompt.rpId = request["rpId"].toString();
    if (!prompt.rpId.isEmpty()) {
        prompt.accounts = m_handler.accounts(prompt.rpId, request["allowCredentials"].toArray());
    }
    if (prompt.accounts.isEmpty()) {
        // Nothing to sign with, this only creates the error message
        auto unconfirmed = request;
        unconfirmed["userPresent"] = false;
        unconfirmed["userVerified"] = false;
        const auto response = m_handler.handle(unconfirmed);
        respond(response.contains("errorCode") ? response : declined(request["type"].toString()));
        return;
    }
    ask(prompt, request["type"].toString(), std::move(respond), [this, request, accounts = prompt.accounts](int choice) {
        auto confirmed = request;
        confirmed["allowCredentials"] = QJsonArray{accounts[choice].credentialId};
        confirmed["userPresent"] = true;
        // The app only sends the request after Windows Hello
        confirmed["userVerified"] = true;
        return m_handler.handle(confirmed);
    });
}

void PasskeyAppRequests::create(const QJsonObject& request, Respond respond)
{
    const auto target = request["targetEntry"].toObject();
    const auto db = m_handler.targetDatabase(request);
    PasskeyPrompt prompt;
    prompt.action = PasskeyPrompt::Register;
    prompt.rpId = request["rpId"].toString();
    if (!db || prompt.rpId.isEmpty()) {
        // Only creates the error message, there is no database to save to
        respond(db ? m_handler.handle({{"type", request["type"]}}) : m_handler.handle(request));
        return;
    }
    prompt.accounts << PasskeyPrompt::Account{{},
                                              request["userName"].toString(),
                                              db->rootGroup()->uuidToHex(),
                                              PasskeyProviderHandler::databaseName(db)};
    if (const auto* existing = m_handler.excludedEntry(db, request)) {
        prompt.existingEntry = PasskeyProviderHandler::entryName(existing);
    } else if (const auto* entry = m_handler.replacedEntry(db, request)) {
        prompt.replacedEntry = PasskeyProviderHandler::entryName(entry);
    }
    // The user can switch to another database while the prompt is open
    auto confirmed = request;
    if (target.isEmpty()) {
        confirmed["targetDatabase"] = QJsonObject{{"id", db->rootGroup()->uuidToHex()}};
    }
    ask(prompt, request["type"].toString(), std::move(respond), [this, confirmed](int) {
        return m_handler.handle(confirmed);
    });
}

void PasskeyAppRequests::ask(const PasskeyPrompt& prompt,
                             const QString& type,
                             Respond respond,
                             std::function<QJsonObject(int)> accepted)
{
    // The app does not tell when its request was canceled, so a new one replaces it
    m_ui.cancel();
    m_ui.ask(prompt,
             [type, count = prompt.accounts.size(), respond = std::move(respond), accepted = std::move(accepted)](
                 int choice) { respond(choice < 0 || choice >= count ? declined(type) : accepted(choice)); });
}
