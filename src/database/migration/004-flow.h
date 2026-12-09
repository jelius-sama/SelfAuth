/*
- SPDX-License-Identifier: AGPL-3.0-or-later
- Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef FLOW_MIGRATION_004_
#define FLOW_MIGRATION_004_

// In-progress sign-ins (the selfauth_flow cookie), PoW challenges, and email
// OTP challenges.
// user_id is NULL when the submitted email did not match a user, so a failed
// flow can still be recorded without revealing that.
// session_id is NULL for a fresh sign-in and non-NULL for a step-up flow on an
// existing SSO session.
// A flow is single-use: once state = 'complete' it is never reused.
static const char *FLOW_MIGRATION_004 =
    "BEGIN;\n"
    "CREATE TABLE auth_flows (\n"
    "    id                INTEGER PRIMARY KEY,\n"
    "    token_hash        BLOB    NOT NULL UNIQUE,\n"
    "    user_id           INTEGER REFERENCES users(id) ON DELETE CASCADE,\n"
    "    session_id        INTEGER REFERENCES sessions(id) ON DELETE CASCADE,\n"
    "    service_id        INTEGER REFERENCES services(id) ON DELETE SET "
    "NULL,\n"
    "    return_url        TEXT,\n"
    "    state             TEXT    NOT NULL DEFAULT 'pending'\n"
    "                              CHECK (state IN ('pending', 'complete',\n"
    "                                               'failed', 'blocked')),\n"
    "    pow_required      INTEGER NOT NULL DEFAULT 0 CHECK (pow_required IN "
    "(0, 1)),\n"
    "    pow_satisfied_at  INTEGER,\n"
    "    otp_required      INTEGER NOT NULL DEFAULT 0 CHECK (otp_required IN "
    "(0, 1)),\n"
    "    otp_satisfied_at  INTEGER,\n"
    "    attempts          INTEGER NOT NULL DEFAULT 0,\n"
    "    ip                TEXT,\n"
    "    user_agent        TEXT,\n"
    "    created_at        INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    expires_at        INTEGER NOT NULL,\n"
    "    completed_at      INTEGER\n"
    ") STRICT;\n"
    "CREATE INDEX idx_flows_expires ON auth_flows(expires_at);\n"
    "CREATE INDEX idx_flows_user    ON auth_flows(user_id);\n"
    "CREATE INDEX idx_flows_session ON auth_flows(session_id) WHERE session_id "
    "IS NOT NULL;\n"
    "\n"
    "CREATE TABLE pow_challenges (\n"
    "    id          INTEGER PRIMARY KEY,\n"
    "    flow_id     INTEGER NOT NULL REFERENCES auth_flows(id) ON DELETE "
    "CASCADE,\n"
    "    challenge   TEXT    NOT NULL UNIQUE,\n"
    "    algorithm   TEXT    NOT NULL DEFAULT 'sha256' CHECK (algorithm IN "
    "('sha256')),\n"
    "    difficulty  INTEGER NOT NULL CHECK (difficulty BETWEEN 0 AND 40),\n"
    "    issued_at   INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    expires_at  INTEGER NOT NULL,\n"
    "    solved_at   INTEGER,\n"
    "    nonce       TEXT,\n"
    "    attempts    INTEGER NOT NULL DEFAULT 0\n"
    ") STRICT;\n"
    "CREATE INDEX idx_pow_flow ON pow_challenges(flow_id);\n"
    "\n"
    "CREATE TABLE otp_challenges (\n"
    "    id          INTEGER PRIMARY KEY,\n"
    "    flow_id     INTEGER NOT NULL REFERENCES auth_flows(id) ON DELETE "
    "CASCADE,\n"
    "    code_hash   BLOB    NOT NULL,\n"
    "    issued_at   INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    expires_at  INTEGER NOT NULL,\n"
    "    used_at     INTEGER,\n"
    "    attempts    INTEGER NOT NULL DEFAULT 0\n"
    ") STRICT;\n"
    "CREATE INDEX idx_otp_flow ON otp_challenges(flow_id);\n"
    "PRAGMA user_version = 4;\n"
    "COMMIT;\n";

#endif // FLOW_MIGRATION_004_
