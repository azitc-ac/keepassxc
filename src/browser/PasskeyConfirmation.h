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

#ifndef KEEPASSXC_PASSKEYCONFIRMATION_H
#define KEEPASSXC_PASSKEYCONFIRMATION_H

#include "PasskeyPrompt.h"
#include "PasskeyProviderHandler.h"

#include <QDeadlineTimer>
#include <QHash>
#include <QObject>
#include <QPointer>

class QDialog;

/**
 * Asks the user in a window before a passkey is used or created.
 */
class PasskeyConfirmation : public QObject, public PasskeyPrompt::Ui
{
    Q_OBJECT

public:
    explicit PasskeyConfirmation(PasskeyProviderHandler::Backend& backend, QObject* parent = nullptr);
    ~PasskeyConfirmation() override;

    void ask(const PasskeyPrompt& prompt, std::function<void(int)> done) override;
    void cancel() override;

    // The user has just proven to know the credentials of this database
    void setVerified(const QSharedPointer<Database>& db);
    void clearVerified();

protected:
    bool eventFilter(QObject* object, QEvent* event) override;

private:
    enum class Verification
    {
        Done,
        Password,
        // The database has no password, so it has to be unlocked again
        Unlock
    };
    Verification neededVerification(const PasskeyPrompt& prompt, int account) const;
    bool checkPassword(const QString& databaseId, const QString& password);
    QSharedPointer<Database> findDatabase(const QString& databaseId) const;

    PasskeyProviderHandler::Backend& m_backend;
    QPointer<QDialog> m_dialog;
    QPointer<QWidget> m_password;
    QDeadlineTimer m_tooEarly;
    QHash<QString, QDeadlineTimer> m_verified;

    Q_DISABLE_COPY(PasskeyConfirmation);
};

#endif // KEEPASSXC_PASSKEYCONFIRMATION_H
