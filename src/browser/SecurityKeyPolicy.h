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

#ifndef KEEPASSXC_SECURITYKEYPOLICY_H
#define KEEPASSXC_SECURITYKEYPOLICY_H

// Decides when the virtual security key is plugged in
struct SecurityKeyPolicy
{
    bool inRemoteSessions = false;
    bool inLocalSessions = false;
    // Other users of a shared computer can send requests to the key, so it is not plugged in there by default
    bool onSharedComputer = false;

    struct State
    {
        bool remoteSession = false;
        // Nobody can see the prompt in a disconnected session
        bool sessionActive = false;
        bool otherUsers = false;
        bool multiUserHost = false;
    };

    bool isEnabled() const
    {
        return inRemoteSessions || inLocalSessions;
    }

    bool allows(const State& state) const
    {
        return state.sessionActive && (state.remoteSession ? inRemoteSessions : inLocalSessions)
               && (onSharedComputer || (!state.otherUsers && !state.multiUserHost));
    }
};

#endif // KEEPASSXC_SECURITYKEYPOLICY_H
