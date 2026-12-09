/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import SQLite
import Shim

private func getHeader(_ ctx: OpaquePointer, _ name: Swift.String) -> Optional<Swift.String> {
    var raw = Server.header(ctx, name)
    defer {
        if raw.data != nil {
            string.destroy(&raw)
        }
    }
    guard raw.data != nil && raw.len != 0 else {
        return nil
    }
    return String.into(raw)
}

private func sendJSON(_ ctx: OpaquePointer, status: Swift.UInt16, body: Swift.String) {
    Server.setHeader(ctx, "Cache-Control", "no-store")
    Server.json(ctx, status, body, body.utf8.count)
}

private func sendGenericReject(
    _ ctx: OpaquePointer,
    status: Swift.UInt16,
    message: Optional<Swift.String> = nil
) {
    let body: Swift.String
    if let message, !message.isEmpty {
        body =
            "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"\(AuthHelpers.escapeJSON(message))\"}"
    } else {
        body = "{\"status\":\"reject\",\"reason\":\"generic\"}"
    }
    sendJSON(ctx, status: status, body: body)
}

private func trimASCII(_ s: Swift.String) -> Swift.String {
    var start = s.startIndex
    var end = s.endIndex
    while start < end {
        let c = s[start]
        if c == " " || c == "\t" || c == "\n" || c == "\r" {
            start = s.index(after: start)
        } else {
            break
        }
    }
    while end > start {
        let prev = s.index(before: end)
        let c = s[prev]
        if c == " " || c == "\t" || c == "\n" || c == "\r" {
            end = prev
        } else {
            break
        }
    }
    return Swift.String(s[start..<end])
}

private func extractClientIp(_ ctx: OpaquePointer) -> Optional<Swift.String> {
    if let xff = getHeader(ctx, "X-Forwarded-For"), !xff.isEmpty {
        if let comma = xff.firstIndex(of: ",") {
            let first = trimASCII(Swift.String(xff[..<comma]))
            if !first.isEmpty { return first }
        } else {
            let trimmed = trimASCII(xff)
            if !trimmed.isEmpty { return trimmed }
        }
    }
    if let realIp = getHeader(ctx, "X-Real-IP") {
        let trimmed = trimASCII(realIp)
        if !trimmed.isEmpty { return trimmed }
    }
    return nil
}

private func stripPort(_ host: Swift.String) -> Swift.String {
    if let colon = host.lastIndex(of: ":") {
        let candidate = Swift.String(host[..<colon])
        if !candidate.isEmpty {
            return candidate
        }
    }
    return host
}

private func cookieDomain(for host: Swift.String) -> Swift.String {
    let lower = stripPort(host).lowercased()
    if lower == "jelius.dev" || lower.hasSuffix(".jelius.dev") {
        return ".jelius.dev"
    }
    return ""
}

private func queryServiceIdByHost(_ db: OpaquePointer, host: Swift.String) -> Optional<Swift.Int64>
{
    func lookup(_ candidate: Swift.String) -> Optional<Swift.Int64> {
        let sql: Swift.String = "SELECT id FROM services WHERE host = ?1 LIMIT 1;"
        var stmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
            if let stmt { sqlite3_finalize(stmt) }
            return nil
        }
        defer { sqlite3_finalize(validStmt) }

        _ = candidate.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
        return sqlite3_step(validStmt) == SQLITE_ROW ? sqlite3_column_int64(validStmt, 0) : nil
    }

    if let id = lookup(host) {
        return id
    }
    let bare = stripPort(host)
    if bare != host {
        return lookup(bare)
    }
    return nil
}

private func queryActiveSessionOwner(_ db: OpaquePointer, tokenHash: Array<Swift.UInt8>)
    -> Optional<(sessionId: Swift.Int64, userId: Swift.Int64)>
{
    let sql: Swift.String = """
        SELECT id, user_id FROM sessions
        WHERE token_hash = ?1
          AND revoked_at IS NULL
          AND expires_at > unixepoch()
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = AuthHelpers.bindBlob(validStmt, 1, tokenHash)
    guard sqlite3_step(validStmt) == SQLITE_ROW else {
        return nil
    }
    return (sqlite3_column_int64(validStmt, 0), sqlite3_column_int64(validStmt, 1))
}

private func execInt64(_ db: OpaquePointer, _ sql: Swift.String, _ value: Swift.Int64) -> Swift.Bool
{
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return false
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, value)
    return sqlite3_step(validStmt) == SQLITE_DONE
}

private func failPendingFlowByTokenHash(_ db: OpaquePointer, tokenHash: Array<Swift.UInt8>)
    -> Swift.Bool
{
    let sql: Swift.String = """
        UPDATE auth_flows
        SET state = 'failed'
        WHERE token_hash = ?1 AND state = 'pending';
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return false
    }
    defer { sqlite3_finalize(validStmt) }

    _ = AuthHelpers.bindBlob(validStmt, 1, tokenHash)
    return sqlite3_step(validStmt) == SQLITE_DONE
}

@c internal func api_auth_logout(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let r else {
        return result.err("empty request pointer received")
    }
    let req = r.assumingMemoryBound(to: Request.self).pointee

    guard let ctx = req.Context else {
        return result.err("empty request context received")
    }

    // 1. CSRF check (Origin must match Host)
    let rawHost = trimASCII(getHeader(ctx, "X-Forwarded-Host") ?? getHeader(ctx, "Host") ?? "")
    let origin = getHeader(ctx, "Origin")
    guard AuthHelpers.isValidOrigin(origin: origin, host: rawHost) else {
        sendGenericReject(ctx, status: 403, message: "invalid origin")
        return result.ok_ptr(nil)
    }

    // 2. Optional JSON body: {} or { "scope": "current" | "all" }
    var revokeAll = false
    if let rawData = req.Body.data, req.Body.len > 0 {
        let contentType = getHeader(ctx, "Content-Type") ?? ""
        guard contentType.lowercased().hasPrefix("application/json") else {
            sendGenericReject(ctx, status: 415, message: "content type must be application/json")
            return result.ok_ptr(nil)
        }

        let ptr = UnsafeRawPointer(rawData).assumingMemoryBound(to: Swift.UInt8.self)
        let utf8Buffer = UnsafeBufferPointer(start: ptr, count: Swift.Int(req.Body.len))

        let parsed: JSONValue
        do {
            parsed = try JSON.parse(utf8: utf8Buffer)
        } catch {
            sendGenericReject(ctx, status: 400, message: "invalid JSON payload")
            return result.ok_ptr(nil)
        }

        guard case .object(let dict) = parsed else {
            sendGenericReject(ctx, status: 400, message: "invalid JSON payload")
            return result.ok_ptr(nil)
        }

        if let scopeVal = dict["scope"] {
            guard case .string(let rawScope) = scopeVal else {
                sendGenericReject(ctx, status: 400, message: "invalid scope field")
                return result.ok_ptr(nil)
            }
            let scope = trimASCII(rawScope).lowercased()
            if scope == "all" {
                revokeAll = true
            } else if scope != "current" && !scope.isEmpty {
                sendGenericReject(ctx, status: 400, message: "unknown logout scope")
                return result.ok_ptr(nil)
            }
        }
    }

    guard let db = Database.conn else {
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_logout: database connection is nil")
    }

    let cookieHeader = getHeader(ctx, "Cookie")
    let authTokenOpt = AuthHelpers.parseCookie(cookieHeader, name: AuthCookieName.auth)
        .flatMap { s -> Optional<Swift.String> in
            let t = trimASCII(s)
            return t.isEmpty ? nil : t
        }
    let flowTokenOpt = AuthHelpers.parseCookie(cookieHeader, name: AuthCookieName.flow)
        .flatMap { s -> Optional<Swift.String> in
            let t = trimASCII(s)
            return t.isEmpty ? nil : t
        }

    let authHashOpt = authTokenOpt.flatMap { AuthCrypto.sha256Raw($0) }
    let flowHashOpt = flowTokenOpt.flatMap { AuthCrypto.sha256Raw($0) }

    let clientIp = extractClientIp(ctx)
    let userAgent = getHeader(ctx, "User-Agent")
    let serviceId = rawHost.isEmpty ? nil : queryServiceIdByHost(db, host: rawHost.lowercased())

    // 3. Revoke session(s) and abandon any pending flow atomically
    if authHashOpt != nil || flowHashOpt != nil {
        guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_logout: BEGIN failed: \(msg)")
        }

        if let authHash = authHashOpt {
            if revokeAll {
                // Only allow revoking all sessions if the presented session is currently valid
                if let owner = queryActiveSessionOwner(db, tokenHash: authHash) {
                    let revokeAllSQL: Swift.String = """
                        UPDATE sessions
                        SET revoked_at = unixepoch(), revoked_reason = 'logout_all'
                        WHERE user_id = ?1 AND revoked_at IS NULL;
                        """
                    let clearStepupsSQL: Swift.String = """
                        DELETE FROM session_stepups
                        WHERE session_id IN (SELECT id FROM sessions WHERE user_id = ?1);
                        """
                    let failStepupFlowsSQL: Swift.String = """
                        UPDATE auth_flows
                        SET state = 'failed'
                        WHERE user_id = ?1 AND session_id IS NOT NULL AND state = 'pending';
                        """

                    guard execInt64(db, revokeAllSQL, owner.userId),
                        execInt64(db, clearStepupsSQL, owner.userId),
                        execInt64(db, failStepupFlowsSQL, owner.userId)
                    else {
                        let msg = AuthHelpers.sqliteErrorMessage(db)
                        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                        sendGenericReject(ctx, status: 500, message: "internal server error")
                        return result.err("api_auth_logout: revoke_all failed: \(msg)")
                    }

                    AuthHelpers.recordAuthEvent(
                        db,
                        kind: "logout",
                        userId: owner.userId,
                        serviceId: serviceId,
                        ip: clientIp,
                        userAgent: userAgent,
                        detail: "all_sessions"
                    )
                }
            } else {
                let revokeOneSQL: Swift.String = """
                    UPDATE sessions
                    SET revoked_at = unixepoch(), revoked_reason = 'logout'
                    WHERE token_hash = ?1 AND revoked_at IS NULL
                    RETURNING id, user_id;
                    """
                var stmt: Optional<OpaquePointer> = nil
                guard sqlite3_prepare_v2(db, revokeOneSQL, -1, &stmt, nil) == SQLITE_OK,
                    let validStmt = stmt
                else {
                    let msg = AuthHelpers.sqliteErrorMessage(db)
                    if let stmt { sqlite3_finalize(stmt) }
                    sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                    sendGenericReject(ctx, status: 500, message: "internal server error")
                    return result.err("api_auth_logout: prepare failed: \(msg)")
                }

                _ = AuthHelpers.bindBlob(validStmt, 1, authHash)
                let rc = sqlite3_step(validStmt)
                var revokedSession: Optional<(id: Swift.Int64, userId: Swift.Int64)> = nil
                if rc == SQLITE_ROW {
                    revokedSession = (
                        sqlite3_column_int64(validStmt, 0),
                        sqlite3_column_int64(validStmt, 1)
                    )
                }
                sqlite3_finalize(validStmt)

                guard rc == SQLITE_ROW || rc == SQLITE_DONE else {
                    let msg = AuthHelpers.sqliteErrorMessage(db)
                    sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                    sendGenericReject(ctx, status: 500, message: "internal server error")
                    return result.err("api_auth_logout: revoke failed: \(msg)")
                }

                if let revoked = revokedSession {
                    let clearStepupsSQL: Swift.String =
                        "DELETE FROM session_stepups WHERE session_id = ?1;"
                    let failStepupFlowsSQL: Swift.String = """
                        UPDATE auth_flows
                        SET state = 'failed'
                        WHERE session_id = ?1 AND state = 'pending';
                        """

                    guard execInt64(db, clearStepupsSQL, revoked.id),
                        execInt64(db, failStepupFlowsSQL, revoked.id)
                    else {
                        let msg = AuthHelpers.sqliteErrorMessage(db)
                        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                        sendGenericReject(ctx, status: 500, message: "internal server error")
                        return result.err("api_auth_logout: cleanup failed: \(msg)")
                    }

                    AuthHelpers.recordAuthEvent(
                        db,
                        kind: "logout",
                        userId: revoked.userId,
                        serviceId: serviceId,
                        ip: clientIp,
                        userAgent: userAgent,
                        detail: "session:\(revoked.id)"
                    )
                }
            }
        }

        if let flowHash = flowHashOpt {
            guard failPendingFlowByTokenHash(db, tokenHash: flowHash) else {
                let msg = AuthHelpers.sqliteErrorMessage(db)
                sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                sendGenericReject(ctx, status: 500, message: "internal server error")
                return result.err("api_auth_logout: fail flow failed: \(msg)")
            }
        }

        guard sqlite3_exec(db, "COMMIT;", nil, nil, nil) == SQLITE_OK else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_logout: COMMIT failed: \(msg)")
        }
    }

    // 4. Clear both cookies and return next:"done" -> /_selfauth/
    Server.addHeader(ctx, "Set-Cookie", AuthHelpers.clearFlowCookie())
    Server.addHeader(
        ctx,
        "Set-Cookie",
        AuthHelpers.clearAuthCookie(domain: cookieDomain(for: rawHost))
    )
    sendJSON(
        ctx,
        status: 200,
        body: "{\"status\":\"accept\",\"next\":\"done\",\"redirect\":\"/_selfauth/\"}"
    )
    return result.ok_ptr(nil)
}
