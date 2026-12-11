/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import SQLite
import Shim

// FIXME: Remove duplicate or unnecessary functions

private struct AuthService {
    var id: Swift.Int64
    var slug: Swift.String
    var name: Swift.String
    var host: Swift.String
    var requirePow: Swift.Bool
    var powDifficulty: Swift.Int
    var requireOtp: Swift.Bool
    var stepupTtlSeconds: Swift.Int64
}

private struct AuthSession {
    var id: Swift.Int64
    var userId: Swift.Int64
    var createdAt: Swift.Int64
    var expiresAt: Swift.Int64
    var lastSeenAt: Swift.Int64
    var now: Swift.Int64
    var username: Swift.String
    var email: Swift.String
    var role: Swift.String
    var status: Swift.String
}

private struct ApiKeyAuth {
    var keyId: Swift.Int64
    var userId: Swift.Int64
    var lastUsedAt: Optional<Swift.Int64>
    var username: Swift.String
    var email: Swift.String
    var role: Swift.String
    var status: Swift.String
}

private struct PendingStepupFlow {
    var flowId: Swift.Int64
    var needsPow: Swift.Bool
    var needsOtp: Swift.Bool
}

// NOTE: good contender, see line 10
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

private func sendRedirect(_ ctx: OpaquePointer, location: Swift.String) {
    Server.setHeader(ctx, "Cache-Control", "no-store")
    Server.setHeader(ctx, "Location", location)
    Server.text(ctx, 302, "")
}

private func columnText(_ stmt: OpaquePointer, _ index: Swift.Int32) -> Swift.String {
    if let ptr = sqlite3_column_text(stmt, index) {
        let rawPtr = UnsafeRawPointer(ptr).assumingMemoryBound(to: CChar.self)
        return Swift.String(cString: rawPtr)
    }
    return ""
}

// NOTE: good contender, see line 10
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

private func percentEncodeQuery(_ s: Swift.String) -> Swift.String {
    let hex: Array<Swift.UInt8> = Array("0123456789ABCDEF".utf8)
    var out: Array<Swift.UInt8> = Array.init()
    out.reserveCapacity(s.utf8.count)
    for b in s.utf8 {
        let isUnreserved =
            (b >= 0x41 && b <= 0x5A)
            || (b >= 0x61 && b <= 0x7A)
            || (b >= 0x30 && b <= 0x39)
            || b == 0x2D || b == 0x5F || b == 0x2E || b == 0x7E
        if isUnreserved {
            out.append(b)
        } else {
            out.append(0x25)  // '%'
            out.append(hex[Swift.Int(b >> 4)])
            out.append(hex[Swift.Int(b & 0x0F)])
        }
    }
    return Swift.String(decoding: out, as: UTF8.self)
}

private func isBrowserNavigation(_ ctx: OpaquePointer, originalUri: Swift.String) -> Swift.Bool {
    if originalUri == "/api" || originalUri.hasPrefix("/api/") || originalUri.hasPrefix("/api?") {
        return false
    }
    if let method = getHeader(ctx, "X-Forwarded-Method"), !method.isEmpty {
        let upper = method.uppercased()
        if upper != "GET" && upper != "HEAD" {
            return false
        }
    }
    if let xrw = getHeader(ctx, "X-Requested-With"), xrw.lowercased() == "xmlhttprequest" {
        return false
    }
    if let secMode = getHeader(ctx, "Sec-Fetch-Mode"), !secMode.isEmpty {
        return secMode.lowercased() == "navigate"
    }
    if let accept = getHeader(ctx, "Accept") {
        return accept.lowercased().contains("text/html")
    }
    return false
}

private func cookieDomain(for host: Swift.String) -> Swift.String {
    let lower = host.lowercased()
    if lower == "jelius.dev" || lower.hasSuffix(".jelius.dev") {
        return ".jelius.dev"
    }
    return ""
}

private func queryActiveIpBlock(_ db: OpaquePointer, ip: Swift.String) -> Optional<Swift.String> {
    let sql: Swift.String = """
        SELECT reference FROM blocks
        WHERE ip = ?1
          AND lifted_at IS NULL
          AND (expires_at IS NULL OR expires_at > unixepoch())
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = ip.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
    if sqlite3_step(validStmt) == SQLITE_ROW {
        return columnText(validStmt, 0)
    }
    return nil
}

private func queryActiveUserBlock(_ db: OpaquePointer, userId: Swift.Int64) -> Optional<
    Swift.String
> {
    let sql: Swift.String = """
        SELECT reference FROM blocks
        WHERE user_id = ?1
          AND lifted_at IS NULL
          AND (expires_at IS NULL OR expires_at > unixepoch())
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    if sqlite3_step(validStmt) == SQLITE_ROW {
        return columnText(validStmt, 0)
    }
    return nil
}

private func queryServiceByHost(_ db: OpaquePointer, host: Swift.String) -> Optional<AuthService> {
    func lookup(_ candidate: Swift.String) -> Optional<AuthService> {
        let sql: Swift.String = """
            SELECT id, slug, name, host, require_pow, COALESCE(pow_difficulty, 18), require_otp, stepup_ttl_seconds
            FROM services
            WHERE host = ?1 AND enabled = 1
            LIMIT 1;
            """
        var stmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
            if let stmt { sqlite3_finalize(stmt) }
            return nil
        }
        defer { sqlite3_finalize(validStmt) }

        _ = candidate.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
        guard sqlite3_step(validStmt) == SQLITE_ROW else {
            return nil
        }
        return AuthService(
            id: sqlite3_column_int64(validStmt, 0),
            slug: columnText(validStmt, 1),
            name: columnText(validStmt, 2),
            host: columnText(validStmt, 3),
            requirePow: sqlite3_column_int(validStmt, 4) != 0,
            powDifficulty: Swift.Int(sqlite3_column_int(validStmt, 5)),
            requireOtp: sqlite3_column_int(validStmt, 6) != 0,
            stepupTtlSeconds: sqlite3_column_int64(validStmt, 7)
        )
    }

    if let svc = lookup(host) {
        return svc
    }
    // Fallback: strip :port (e.g., "zaimu.jelius.dev:443" -> "zaimu.jelius.dev")
    if let colon = host.lastIndex(of: ":") {
        let stripped = Swift.String(host[..<colon])
        if !stripped.isEmpty {
            return lookup(stripped)
        }
    }
    return nil
}

private func queryApiKey(
    _ db: OpaquePointer,
    keyHash: Array<Swift.UInt8>,
    serviceId: Swift.Int64
) -> Optional<ApiKeyAuth> {
    let sql: Swift.String = """
        SELECT k.id, k.user_id, k.last_used_at, u.username, u.email, u.role, u.status
        FROM api_keys k
        JOIN users u ON u.id = k.user_id
        JOIN api_key_services ks ON ks.api_key_id = k.id
        WHERE k.key_hash = ?1
          AND ks.service_id = ?2
          AND k.revoked_at IS NULL
          AND (k.expires_at IS NULL OR k.expires_at > unixepoch())
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = AuthHelpers.bindBlob(validStmt, 1, keyHash)
    _ = sqlite3_bind_int64(validStmt, 2, serviceId)

    guard sqlite3_step(validStmt) == SQLITE_ROW else {
        return nil
    }
    let lastUsed: Optional<Swift.Int64> =
        sqlite3_column_type(validStmt, 2) == SQLITE_NULL
        ? nil : sqlite3_column_int64(validStmt, 2)

    return ApiKeyAuth(
        keyId: sqlite3_column_int64(validStmt, 0),
        userId: sqlite3_column_int64(validStmt, 1),
        lastUsedAt: lastUsed,
        username: columnText(validStmt, 3),
        email: columnText(validStmt, 4),
        role: columnText(validStmt, 5),
        status: columnText(validStmt, 6)
    )
}

private func querySession(_ db: OpaquePointer, tokenHash: Array<Swift.UInt8>) -> Optional<
    AuthSession
> {
    let sql: Swift.String = """
        SELECT s.id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, unixepoch(),
               u.username, u.email, u.role, u.status
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?1
          AND s.revoked_at IS NULL
          AND s.expires_at > unixepoch()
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
    return AuthSession(
        id: sqlite3_column_int64(validStmt, 0),
        userId: sqlite3_column_int64(validStmt, 1),
        createdAt: sqlite3_column_int64(validStmt, 2),
        expiresAt: sqlite3_column_int64(validStmt, 3),
        lastSeenAt: sqlite3_column_int64(validStmt, 4),
        now: sqlite3_column_int64(validStmt, 5),
        username: columnText(validStmt, 6),
        email: columnText(validStmt, 7),
        role: columnText(validStmt, 8),
        status: columnText(validStmt, 9)
    )
}

private func hasServiceAccess(_ db: OpaquePointer, userId: Swift.Int64, serviceId: Swift.Int64)
    -> Swift.Bool
{
    let sql: Swift.String = """
        SELECT 1 FROM user_services
        WHERE user_id = ?1 AND service_id = ?2
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return false
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    _ = sqlite3_bind_int64(validStmt, 2, serviceId)
    return sqlite3_step(validStmt) == SQLITE_ROW
}

private func querySatisfiedStepups(
    _ db: OpaquePointer,
    sessionId: Swift.Int64,
    serviceId: Swift.Int64
) -> (pow: Swift.Bool, otp: Swift.Bool) {
    let sql: Swift.String = """
        SELECT kind FROM session_stepups
        WHERE session_id = ?1 AND service_id = ?2 AND expires_at > unixepoch();
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return (false, false)
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, sessionId)
    _ = sqlite3_bind_int64(validStmt, 2, serviceId)

    var powOk = false
    var otpOk = false
    while sqlite3_step(validStmt) == SQLITE_ROW {
        let kind = columnText(validStmt, 0)
        if kind == "pow" { powOk = true }
        if kind == "otp" { otpOk = true }
    }
    return (powOk, otpOk)
}

private func queryExistingPendingStepupFlow(
    _ db: OpaquePointer,
    flowTokenHash: Array<Swift.UInt8>,
    sessionId: Swift.Int64,
    serviceId: Swift.Int64
) -> Optional<PendingStepupFlow> {
    let sql: Swift.String = """
        SELECT id, pow_required, pow_satisfied_at, otp_required, otp_satisfied_at
        FROM auth_flows
        WHERE token_hash = ?1
          AND session_id = ?2
          AND service_id = ?3
          AND state = 'pending'
          AND expires_at > unixepoch()
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = AuthHelpers.bindBlob(validStmt, 1, flowTokenHash)
    _ = sqlite3_bind_int64(validStmt, 2, sessionId)
    _ = sqlite3_bind_int64(validStmt, 3, serviceId)

    guard sqlite3_step(validStmt) == SQLITE_ROW else {
        return nil
    }
    let flowId = sqlite3_column_int64(validStmt, 0)
    let powReq = sqlite3_column_int(validStmt, 1) != 0
    let powDone = sqlite3_column_type(validStmt, 2) != SQLITE_NULL
    let otpReq = sqlite3_column_int(validStmt, 3) != 0
    let otpDone = sqlite3_column_type(validStmt, 4) != SQLITE_NULL

    return PendingStepupFlow(
        flowId: flowId,
        needsPow: powReq && !powDone,
        needsOtp: otpReq && !otpDone
    )
}

private func createStepupFlow(
    _ db: OpaquePointer,
    session: AuthSession,
    service: AuthService,
    returnUrl: Swift.String,
    needsPow: Swift.Bool,
    needsOtp: Swift.Bool,
    ip: Optional<Swift.String>,
    userAgent: Optional<Swift.String>,
    outError: inout Swift.String
) -> Optional<Swift.String> {
    guard let flowToken = AuthCrypto.randomTokenHex(),
        let flowTokenHash = AuthCrypto.sha256Raw(flowToken)
    else {
        outError = "failed to generate step-up flow token"
        return nil
    }

    guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else {
        outError = "BEGIN failed: \(AuthHelpers.sqliteErrorMessage(db))"
        return nil
    }

    let insertFlowSQL: Swift.String = """
        INSERT INTO auth_flows
            (token_hash, user_id, session_id, service_id, return_url, state,
             pow_required, otp_required, ip, user_agent, expires_at)
        VALUES
            (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8, ?9, unixepoch() + ?10)
        RETURNING id;
        """

    var flowStmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, insertFlowSQL, -1, &flowStmt, nil) == SQLITE_OK,
        let validFlowStmt = flowStmt
    else {
        if let flowStmt { sqlite3_finalize(flowStmt) }
        outError = "step-up flow prepare failed: \(AuthHelpers.sqliteErrorMessage(db))"
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        return nil
    }

    _ = AuthHelpers.bindBlob(validFlowStmt, 1, flowTokenHash)
    _ = sqlite3_bind_int64(validFlowStmt, 2, session.userId)
    _ = sqlite3_bind_int64(validFlowStmt, 3, session.id)
    _ = sqlite3_bind_int64(validFlowStmt, 4, service.id)
    _ = returnUrl.withCString { sqlite3_bind_text(validFlowStmt, 5, $0, -1, sqliteTransient) }
    _ = sqlite3_bind_int(validFlowStmt, 6, needsPow ? 1 : 0)
    _ = sqlite3_bind_int(validFlowStmt, 7, needsOtp ? 1 : 0)
    _ = AuthHelpers.bindOptionalText(validFlowStmt, 8, ip)
    _ = AuthHelpers.bindOptionalText(validFlowStmt, 9, userAgent)
    _ = sqlite3_bind_int64(validFlowStmt, 10, AuthTTL.flowSeconds)

    guard sqlite3_step(validFlowStmt) == SQLITE_ROW else {
        outError = "step-up flow insert failed: \(AuthHelpers.sqliteErrorMessage(db))"
        sqlite3_finalize(validFlowStmt)
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        return nil
    }
    let flowId = sqlite3_column_int64(validFlowStmt, 0)
    sqlite3_finalize(validFlowStmt)

    var otpCodeToSend: Optional<Swift.String> = nil

    if needsPow {
        guard let challenge = AuthCrypto.randomTokenHex(byteCount: 24) else {
            outError = "failed to generate PoW challenge"
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            return nil
        }
        let powSQL: Swift.String = """
            INSERT INTO pow_challenges (flow_id, challenge, algorithm, difficulty, expires_at)
            VALUES (?1, ?2, 'sha256', ?3, unixepoch() + ?4);
            """
        var powStmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, powSQL, -1, &powStmt, nil) == SQLITE_OK,
            let validPowStmt = powStmt
        else {
            if let powStmt { sqlite3_finalize(powStmt) }
            outError = "pow_challenges prepare failed: \(AuthHelpers.sqliteErrorMessage(db))"
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            return nil
        }
        _ = sqlite3_bind_int64(validPowStmt, 1, flowId)
        _ = challenge.withCString { sqlite3_bind_text(validPowStmt, 2, $0, -1, sqliteTransient) }
        _ = sqlite3_bind_int(validPowStmt, 3, Swift.Int32(service.powDifficulty))
        _ = sqlite3_bind_int64(validPowStmt, 4, AuthTTL.powSeconds)

        let rc = sqlite3_step(validPowStmt)
        sqlite3_finalize(validPowStmt)
        guard rc == SQLITE_DONE else {
            outError = "pow_challenges insert failed: \(AuthHelpers.sqliteErrorMessage(db))"
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            return nil
        }

        AuthHelpers.recordAuthEvent(
            db,
            kind: "pow_issued",
            userId: session.userId,
            flowId: flowId,
            serviceId: service.id,
            ip: ip,
            userAgent: userAgent,
            detail: "stepup"
        )
    } else if needsOtp {
        guard let code = AuthCrypto.randomOtpCode(),
            let codeHash = AuthCrypto.sha256Raw(code)
        else {
            outError = "failed to generate OTP challenge"
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            return nil
        }
        let otpSQL: Swift.String = """
            INSERT INTO otp_challenges (flow_id, code_hash, expires_at)
            VALUES (?1, ?2, unixepoch() + ?3);
            """
        var otpStmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, otpSQL, -1, &otpStmt, nil) == SQLITE_OK,
            let validOtpStmt = otpStmt
        else {
            if let otpStmt { sqlite3_finalize(otpStmt) }
            outError = "otp_challenges prepare failed: \(AuthHelpers.sqliteErrorMessage(db))"
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            return nil
        }
        _ = sqlite3_bind_int64(validOtpStmt, 1, flowId)
        _ = AuthHelpers.bindBlob(validOtpStmt, 2, codeHash)
        _ = sqlite3_bind_int64(validOtpStmt, 3, AuthTTL.otpSeconds)

        let rc = sqlite3_step(validOtpStmt)
        sqlite3_finalize(validOtpStmt)
        guard rc == SQLITE_DONE else {
            outError = "otp_challenges insert failed: \(AuthHelpers.sqliteErrorMessage(db))"
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            return nil
        }

        AuthHelpers.recordAuthEvent(
            db,
            kind: "otp_issued",
            userId: session.userId,
            flowId: flowId,
            serviceId: service.id,
            ip: ip,
            userAgent: userAgent,
            detail: "stepup"
        )
        otpCodeToSend = code
    }

    guard sqlite3_exec(db, "COMMIT;", nil, nil, nil) == SQLITE_OK else {
        outError = "COMMIT failed: \(AuthHelpers.sqliteErrorMessage(db))"
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        return nil
    }

    if let code = otpCodeToSend {
        AuthHelpers.sendOtpEmail(to: session.email, code: code, serviceName: service.name)
    }

    return flowToken
}

private func revokeExpiredMaxLifetimeSession(_ db: OpaquePointer, sessionId: Swift.Int64) {
    let sql: Swift.String = """
        UPDATE sessions
        SET revoked_at = unixepoch(), revoked_reason = 'max_lifetime'
        WHERE id = ?1 AND revoked_at IS NULL;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return
    }
    defer { sqlite3_finalize(validStmt) }
    _ = sqlite3_bind_int64(validStmt, 1, sessionId)
    _ = sqlite3_step(validStmt)
}

private func touchApiKeyIfStale(_ db: OpaquePointer, keyId: Swift.Int64) {
    let sql: Swift.String = """
        UPDATE api_keys
        SET last_used_at = unixepoch()
        WHERE id = ?1 AND (last_used_at IS NULL OR (unixepoch() - last_used_at) >= 60);
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return
    }
    defer { sqlite3_finalize(validStmt) }
    _ = sqlite3_bind_int64(validStmt, 1, keyId)
    _ = sqlite3_step(validStmt)
}

@c internal func api_auth_validate(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let r else {
        return result.err("empty request pointer received")
    }
    let req = r.assumingMemoryBound(to: Request.self).pointee

    guard let ctx = req.Context else {
        return result.err("empty request context received")
    }

    guard let db = Database.conn else {
        sendJSON(
            ctx, status: 500,
            body:
                "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"internal server error\"}"
        )
        return result.err("api_auth_check: database connection is nil")
    }

    let rawHost = getHeader(ctx, "X-Forwarded-Host") ?? getHeader(ctx, "Host") ?? ""
    let host = trimASCII(rawHost).lowercased()
    let rawUri = getHeader(ctx, "X-SelfAuth-Original-URI") ?? getHeader(ctx, "X-Forwarded-Uri")
    let originalUri = AuthHelpers.sanitizeReturnPath(rawUri)
    let clientIp = extractClientIp(ctx)
    let userAgent = getHeader(ctx, "User-Agent")
    let isBrowser = isBrowserNavigation(ctx, originalUri: originalUri)

    // 1. Check IP hard block
    if let ip = clientIp, let blockRef = queryActiveIpBlock(db, ip: ip) {
        if isBrowser {
            sendRedirect(ctx, location: "/_selfauth/blocked?ref=\(percentEncodeQuery(blockRef))")
        } else {
            let escapedRef = AuthHelpers.escapeJSON(blockRef)
            sendJSON(
                ctx,
                status: 403,
                body:
                    "{\"status\":\"reject\",\"reason\":\"blocked\",\"reference\":\"\(escapedRef)\"}"
            )
        }
        return result.ok_ptr(nil)
    }

    // 2. Resolve protected service from Host
    guard !host.isEmpty, let service = queryServiceByHost(db, host: host) else {
        sendJSON(
            ctx,
            status: 403,
            body:
                "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"unknown or disabled service\"}"
        )
        return result.ok_ptr(nil)
    }

    // 3. Optional API key auth via Authorization: Bearer <key>
    if let authHeader = getHeader(ctx, "Authorization"),
        authHeader.lowercased().hasPrefix("bearer ")
    {
        let token = trimASCII(Swift.String(authHeader.dropFirst(7)))
        guard !token.isEmpty,
            let keyHash = AuthCrypto.sha256Raw(token),
            let apiKey = queryApiKey(db, keyHash: keyHash, serviceId: service.id),
            apiKey.status == "active"
        else {
            sendJSON(
                ctx,
                status: 401,
                body:
                    "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"invalid api key\"}"
            )
            return result.ok_ptr(nil)
        }

        if let blockRef = queryActiveUserBlock(db, userId: apiKey.userId) {
            let escapedRef = AuthHelpers.escapeJSON(blockRef)
            sendJSON(
                ctx,
                status: 403,
                body:
                    "{\"status\":\"reject\",\"reason\":\"blocked\",\"reference\":\"\(escapedRef)\"}"
            )
            return result.ok_ptr(nil)
        }

        touchApiKeyIfStale(db, keyId: apiKey.keyId)
        Server.setHeader(ctx, "Cache-Control", "no-store")
        Server.setHeader(ctx, "X-SelfAuth-User", apiKey.username)
        Server.setHeader(ctx, "X-SelfAuth-Email", apiKey.email)
        Server.setHeader(ctx, "X-SelfAuth-Role", apiKey.role)
        Server.text(ctx, 200, "")
        return result.ok_ptr(nil)
    }

    // 4. Validate SSO session cookie (selfauth_auth)
    let cookieHeader = getHeader(ctx, "Cookie")
    let rawAuthToken = AuthHelpers.parseCookie(cookieHeader, name: AuthCookieName.auth)

    let sessionOpt: Optional<AuthSession>
    if let token = rawAuthToken, !token.isEmpty, let tokenHash = AuthCrypto.sha256Raw(token) {
        sessionOpt = querySession(db, tokenHash: tokenHash)
    } else {
        sessionOpt = nil
    }

    guard let session = sessionOpt, session.status == "active" else {
        if rawAuthToken != nil {
            Server.setHeader(
                ctx, "Set-Cookie",
                AuthHelpers.clearAuthCookie(domain: cookieDomain(for: service.host)))
        }
        if isBrowser {
            let rd = percentEncodeQuery(originalUri)
            sendRedirect(ctx, location: "/_selfauth/?rd=\(rd)")
        } else {
            sendJSON(
                ctx,
                status: 401,
                body:
                    "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"authentication required\"}"
            )
        }
        return result.ok_ptr(nil)
    }

    // 4b. Enforce absolute max lifetime & apply throttled sliding renewal
    guard
        AuthHelpers.evaluateAndSlideSession(
            db,
            sessionId: session.id,
            createdAt: session.createdAt,
            expiresAt: session.expiresAt,
            lastSeenAt: session.lastSeenAt,
            now: session.now
        )
    else {
        revokeExpiredMaxLifetimeSession(db, sessionId: session.id)
        Server.setHeader(
            ctx, "Set-Cookie",
            AuthHelpers.clearAuthCookie(domain: cookieDomain(for: service.host)))
        if isBrowser {
            let rd = percentEncodeQuery(originalUri)
            sendRedirect(ctx, location: "/_selfauth/?rd=\(rd)")
        } else {
            sendJSON(
                ctx,
                status: 401,
                body:
                    "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"authentication required\"}"
            )
        }
        return result.ok_ptr(nil)
    }

    // 5. Check user hard block
    if let blockRef = queryActiveUserBlock(db, userId: session.userId) {
        if isBrowser {
            sendRedirect(ctx, location: "/_selfauth/blocked?ref=\(percentEncodeQuery(blockRef))")
        } else {
            let escapedRef = AuthHelpers.escapeJSON(blockRef)
            sendJSON(
                ctx,
                status: 403,
                body:
                    "{\"status\":\"reject\",\"reason\":\"blocked\",\"reference\":\"\(escapedRef)\"}"
            )
        }
        return result.ok_ptr(nil)
    }

    // 6. Check per-service access (admins always allowed; remove role check if you want strict user_services)
    if session.role != "admin"
        && !hasServiceAccess(db, userId: session.userId, serviceId: service.id)
    {
        if isBrowser {
            sendRedirect(ctx, location: "/_selfauth/error?reason=forbidden")
        } else {
            sendJSON(
                ctx,
                status: 403,
                body: "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"access denied\"}"
            )
        }
        return result.ok_ptr(nil)
    }

    // 7. Check step-up policy (PoW / OTP) for this service
    if service.requirePow || service.requireOtp {
        let satisfied = querySatisfiedStepups(db, sessionId: session.id, serviceId: service.id)
        let needsPow = service.requirePow && !satisfied.pow
        let needsOtp = service.requireOtp && !satisfied.otp

        if needsPow || needsOtp {
            if !isBrowser {
                sendJSON(
                    ctx,
                    status: 401,
                    body:
                        "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"step-up authentication required\"}"
                )
                return result.ok_ptr(nil)
            }

            // Reuse existing pending step-up flow if browser already has one
            if let existingFlowToken = AuthHelpers.parseCookie(
                cookieHeader, name: AuthCookieName.flow),
                let existingFlowHash = AuthCrypto.sha256Raw(existingFlowToken),
                let pending = queryExistingPendingStepupFlow(
                    db,
                    flowTokenHash: existingFlowHash,
                    sessionId: session.id,
                    serviceId: service.id
                )
            {
                let nextPath = pending.needsPow ? "/_selfauth/pow" : "/_selfauth/otp"
                sendRedirect(ctx, location: nextPath)
                return result.ok_ptr(nil)
            }

            var stepupErr: Swift.String = ""
            guard
                let flowToken = createStepupFlow(
                    db,
                    session: session,
                    service: service,
                    returnUrl: originalUri,
                    needsPow: needsPow,
                    needsOtp: needsOtp,
                    ip: clientIp,
                    userAgent: userAgent,
                    outError: &stepupErr
                )
            else {
                sendJSON(
                    ctx,
                    status: 500,
                    body:
                        "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"internal server error\"}"
                )
                return result.err("api_auth_check: \(stepupErr)")
            }

            Server.setHeader(ctx, "Set-Cookie", AuthHelpers.buildFlowCookie(flowToken))
            let nextPath = needsPow ? "/_selfauth/pow" : "/_selfauth/otp"
            sendRedirect(ctx, location: nextPath)
            return result.ok_ptr(nil)
        }
    }

    // 8. Authenticated & authorized
    Server.setHeader(ctx, "Cache-Control", "no-store")
    Server.setHeader(ctx, "X-SelfAuth-User", session.username)
    Server.setHeader(ctx, "X-SelfAuth-Email", session.email)
    Server.setHeader(ctx, "X-SelfAuth-Role", session.role)
    Server.text(ctx, 200, "")
    return result.ok_ptr(nil)
}
