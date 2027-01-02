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

#ifndef KEEPASSXC_TESTSECURITYKEY_H
#define KEEPASSXC_TESTSECURITYKEY_H

#include <QObject>

class TestSecurityKey : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void testPolicy();
    void testRejectsUnknownBusId();
    void testOnlyOneComputer();
    void testBusIdIsValidOnce();
    void testDescriptors();
    void testInfo();
    void testRegisterAndSignIn_data();
    void testRegisterAndSignIn();
    void testVerificationOnlyWhenRequested();
    void testSilentCheckDoesNotConfirm();
    void testDeclined();
    void testChosenAccount();
    void testUnknownPasskey();
    void testAccountsAreNotRevealed();
    void testExcludedPasskeyNeedsConsent();
    void testOnePasskeyPerAccount();
    void testUnlocksDatabase();
    void testSilentCheckDoesNotUnlock();
    void testUnlockCanceled();
    void testCancel();
    void testRequestWhileSaving();
    void testUnplugClosesPrompt();
    void testWrongSequence();
    void testBusy();
    void testRespondsWhileBusy();
    void testInvalidRequests();
};

#endif // KEEPASSXC_TESTSECURITYKEY_H
