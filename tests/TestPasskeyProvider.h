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

#ifndef KEEPASSXC_TESTPASSKEYPROVIDER_H
#define KEEPASSXC_TESTPASSKEYPROVIDER_H

#include <QObject>

class TestPasskeyProvider : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void testLockedDatabase();
    void testUnlock();
    void testDatabaseName();
    void testCreateAndSignIn_data();
    void testCreateAndSignIn();
    void testCreateSavesDatabase();
    void testCreateRejectsUnknownDatabase();
    void testExcludedCredential();
    void testUnsupportedAlgorithm();
    void testReplaceKeepsHistory();
    void testOnePasskeyPerAccount();
    void testRecycledEntryIsIgnored();
    void testMatchingEntries_data();
    void testMatchingEntries();
    void testInvalidRequests();
    void testFailedSaveIsUndone();
    void testPlaceholders();
    void testPresenceIsNotAssumed();
    void testAppNeedsConsent();
    void testAppIsRetired();
    void testAppShowsReplacedEntry();
    void testAppShowsExistingEntry();
    void testAppSavesToShownDatabase();
};

#endif // KEEPASSXC_TESTPASSKEYPROVIDER_H
