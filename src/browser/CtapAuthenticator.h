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

#ifndef KEEPASSXC_CTAPAUTHENTICATOR_H
#define KEEPASSXC_CTAPAUTHENTICATOR_H

#include "PasskeyProviderHandler.h"

#include <QCborMap>
#include <QObject>
#include <QTimer>

#include <functional>

/**
 * Answers CTAP2 requests like a FIDO2 security key, with the passkeys of the open databases.
 * See https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html
 *
 * Knows nothing about USB, so it can be tested on every platform. Handles one request at a time.
 */
class CtapAuthenticator : public QObject
{
    Q_OBJECT

public:
    struct Account
    {
        QString credentialId;
        QString userName;
        QString databaseId;
        QString databaseName;
    };

    struct Prompt
    {
        enum Action
        {
            SignIn,
            Register,
            SelectKey
        };
        Action action = SelectKey;
        QString rpId;
        // The passkeys to choose from, or the single account to register
        QList<Account> accounts;
        // The website asked for user verification, not only for a click
        bool verify = false;
    };

    class Ui
    {
    public:
        virtual ~Ui() = default;
        // Calls done with the index of the chosen account, or -1 if the user declined
        virtual void ask(const Prompt& prompt, std::function<void(int)> done) = 0;
        virtual void cancel() = 0;
    };

    enum Status : quint8
    {
        Success = 0x00,
        InvalidCommand = 0x01,
        ChannelBusy = 0x06,
        InvalidCbor = 0x12,
        MissingParameter = 0x14,
        CredentialExcluded = 0x19,
        UnsupportedAlgorithm = 0x26,
        InvalidOption = 0x2C,
        KeepaliveCancel = 0x2D,
        NoCredentials = 0x2E,
        // Also used if the user declines. Windows repeats the request forever after the status for that, 0x27.
        UserActionTimeout = 0x2F,
        NotAllowed = 0x30,
        PinAuthInvalid = 0x33,
        PinNotSet = 0x35,
        OtherError = 0x7F
    };

    CtapAuthenticator(PasskeyProviderHandler::Backend& backend, Ui& ui, QObject* parent = nullptr);

    // The ID is only passed on to the response
    void request(quint64 id, const QByteArray& message);
    void cancel();

signals:
    void finished(quint64 id, const QByteArray& response);

private:
    void makeCredential(const QCborMap& params);
    void getAssertion(const QCborMap& params);
    void createPasskey(const QCborMap& params, bool verify);
    void selectKey();
    void sign(const QCborMap& params, const Account& account, bool userPresent, bool verify);
    QList<Account> findAccounts(const QString& rpId, const QCborArray& allowed);
    void ask(const Prompt& prompt, std::function<void(int)> accepted);
    void whenUnlocked(std::function<void()> next);
    void pollUnlock(bool show);
    void finish(Status status, const QCborMap& response = {});
    static QCborMap info();

    PasskeyProviderHandler::Backend& m_backend;
    PasskeyProviderHandler m_handler;
    Ui& m_ui;
    QTimer m_unlockTimer;
    std::function<void()> m_afterUnlock;
    int m_idlePolls = 0;
    quint64 m_requestId = 0;
    quint64 m_serial = 0;
    bool m_active = false;
    bool m_saving = false;

    Q_DISABLE_COPY(CtapAuthenticator);
};

#endif // KEEPASSXC_CTAPAUTHENTICATOR_H
