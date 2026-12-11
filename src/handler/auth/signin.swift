/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import SQLite
import Shim

private let dummyPasswordHash: Swift.String =
    "$sha256$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000"

private enum SignInLimits {
    static let maxFailedLoginsBeforeLock: Swift.Int32 = 5
    static let lockDurationSeconds: Swift.Int64 = 15 * 60
    static let ipWindowSeconds: Swift.Int64 = 15 * 60
    static let maxIpFailuresPerWindow: Swift.Int64 = 20
    static let otpWindowSeconds: Swift.Int64 = 15 * 60
    static let maxOtpPerWindow: Swift.Int64 = 5
}

private struct AuthService {
    var id: Swift.Int64
    var slug: Swift.String
    var name: Swift.String
    var host: Swift.String
    var requirePow: Swift.Bool
    var powDifficulty: Swift.Int
    var requireOtp: Swift.Bool
}

private struct AuthUser {
    var id: Swift.Int64
    var username: Swift.String
    var email: Swift.String
    var passwordHash: Swift.String
    var role: Swift.String
    var status: Swift.String
    var failedLoginCount: Swift.Int32
    var lockedUntil: Optional<Swift.Int64>
}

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

private func getQueryParam(_ ctx: OpaquePointer, _ key: Swift.String) -> Optional<Swift.String> {
    var raw = Server.query(ctx, key)
    defer {
        string.destroy(&raw)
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

private func sendBlockedReject(_ ctx: OpaquePointer, reference: Swift.String) {
    let escapedRef = AuthHelpers.escapeJSON(reference)
    sendJSON(
        ctx,
        status: 403,
        body: "{\"status\":\"reject\",\"reason\":\"blocked\",\"reference\":\"\(escapedRef)\"}"
    )
}

private func columnText(_ stmt: OpaquePointer, _ index: Swift.Int32) -> Swift.String {
    if let ptr = sqlite3_column_text(stmt, index) {
        let rawPtr = UnsafeRawPointer(ptr).assumingMemoryBound(to: CChar.self)
        return Swift.String(cString: rawPtr)
    }
    return ""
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

private func hexVal(_ b: Swift.UInt8) -> Optional<Swift.UInt8> {
    if b >= 0x30 && b <= 0x39 { return b - 0x30 }
    if b >= 0x41 && b <= 0x46 { return b - 0x41 + 10 }
    if b >= 0x61 && b <= 0x66 { return b - 0x61 + 10 }
    return nil
}

private func percentDecode(_ s: Swift.String) -> Swift.String {
    let bytes: Array<Swift.UInt8> = Array(s.utf8)
    var out: Array<Swift.UInt8> = Array.init()
    out.reserveCapacity(bytes.count)
    var i: Swift.Int = 0
    while i < bytes.count {
        if bytes[i] == 0x25, i + 2 < bytes.count,
            let hi = hexVal(bytes[i + 1]),
            let lo = hexVal(bytes[i + 2])
        {
            out.append((hi << 4) | lo)
            i += 3
        } else if bytes[i] == 0x2B {
            out.append(0x20)
            i += 1
        } else {
            out.append(bytes[i])
            i += 1
        }
    }
    return Swift.String(decoding: out, as: UTF8.self)
}

/// Extracts `rd` query param from the request or from the browser's `Referer` URL.
private func extractReturnPath(_ ctx: OpaquePointer) -> Swift.String {
    if let rd = getQueryParam(ctx, "rd"), !rd.isEmpty {
        return AuthHelpers.sanitizeReturnPath(rd)
    }
    if let referer = getHeader(ctx, "Referer"),
        let qMark = referer.firstIndex(of: "?")
    {
        let queryPart = referer[referer.index(after: qMark)...]
        for pair in queryPart.split(separator: "&") {
            if pair.hasPrefix("rd=") {
                let rawVal = Swift.String(pair.dropFirst(3))
                return AuthHelpers.sanitizeReturnPath(percentDecode(rawVal))
            }
        }
    }
    return "/"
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

private func buildRedirectUrl(_ ctx: OpaquePointer, serviceHost: Swift.String, path: Swift.String)
    -> Swift.String
{
    let scheme: Swift.String
    if let proto = getHeader(ctx, "X-Forwarded-Proto") {
        let lower = trimASCII(proto).lowercased()
        scheme = (lower == "http" || lower == "https") ? lower : "https"
    } else {
        let lowerHost = serviceHost.lowercased()
        if lowerHost == "localhost" || lowerHost.hasPrefix("localhost:")
            || lowerHost == "127.0.0.1" || lowerHost.hasPrefix("127.0.0.1:")
        {
            scheme = "http"
        } else {
            scheme = "https"
        }
    }
    return "\(scheme)://\(serviceHost)\(path)"
}

private func queryUnixEpoch(_ db: OpaquePointer) -> Swift.Int64 {
    let sql: Swift.String = "SELECT unixepoch();"
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return 0
    }
    defer { sqlite3_finalize(validStmt) }
    return sqlite3_step(validStmt) == SQLITE_ROW ? sqlite3_column_int64(validStmt, 0) : 0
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
    return sqlite3_step(validStmt) == SQLITE_ROW ? columnText(validStmt, 0) : nil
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
    return sqlite3_step(validStmt) == SQLITE_ROW ? columnText(validStmt, 0) : nil
}

private func countRecentEventsByIp(
    _ db: OpaquePointer,
    kind: Swift.String,
    ip: Swift.String,
    windowSeconds: Swift.Int64
) -> Swift.Int64 {
    let sql: Swift.String = """
        SELECT COUNT(*) FROM auth_events
        WHERE kind = ?1 AND ip = ?2 AND at > unixepoch() - ?3;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return 0
    }
    defer { sqlite3_finalize(validStmt) }

    _ = kind.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
    _ = ip.withCString { sqlite3_bind_text(validStmt, 2, $0, -1, sqliteTransient) }
    _ = sqlite3_bind_int64(validStmt, 3, windowSeconds)
    return sqlite3_step(validStmt) == SQLITE_ROW ? sqlite3_column_int64(validStmt, 0) : 0
}

private func countRecentOtpIssued(
    _ db: OpaquePointer,
    userId: Swift.Int64,
    windowSeconds: Swift.Int64
) -> Swift.Int64 {
    let sql: Swift.String = """
        SELECT COUNT(*) FROM auth_events
        WHERE kind = 'otp_issued' AND user_id = ?1 AND at > unixepoch() - ?2;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return 0
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    _ = sqlite3_bind_int64(validStmt, 2, windowSeconds)
    return sqlite3_step(validStmt) == SQLITE_ROW ? sqlite3_column_int64(validStmt, 0) : 0
}

private func queryServiceByHost(_ db: OpaquePointer, host: Swift.String) -> Optional<AuthService> {
    func lookup(_ candidate: Swift.String) -> Optional<AuthService> {
        let sql: Swift.String = """
            SELECT id, slug, name, host, require_pow, COALESCE(pow_difficulty, 18), require_otp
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
            requireOtp: sqlite3_column_int(validStmt, 6) != 0
        )
    }

    if let svc = lookup(host) {
        return svc
    }
    let bare = stripPort(host)
    if bare != host {
        return lookup(bare)
    }
    return nil
}

private func queryUserByIdentifier(_ db: OpaquePointer, identifier: Swift.String) -> Optional<
    AuthUser
> {
    let sql: Swift.String = """
        SELECT id, username, email, password_hash, role, status, failed_login_count, locked_until
        FROM users
        WHERE email = ?1 OR username = ?1
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = identifier.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
    guard sqlite3_step(validStmt) == SQLITE_ROW else {
        return nil
    }
    let lockedUntil: Optional<Swift.Int64> =
        sqlite3_column_type(validStmt, 7) == SQLITE_NULL
        ? nil : sqlite3_column_int64(validStmt, 7)

    return AuthUser(
        id: sqlite3_column_int64(validStmt, 0),
        username: columnText(validStmt, 1),
        email: columnText(validStmt, 2),
        passwordHash: columnText(validStmt, 3),
        role: columnText(validStmt, 4),
        status: columnText(validStmt, 5),
        failedLoginCount: sqlite3_column_int(validStmt, 6),
        lockedUntil: lockedUntil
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

private func recordFailedPasswordAttempt(_ db: OpaquePointer, userId: Swift.Int64) {
    let sql: Swift.String = """
        UPDATE users
        SET failed_login_count = CASE
                WHEN locked_until IS NOT NULL AND locked_until <= unixepoch() THEN 1
                ELSE failed_login_count + 1
            END,
            locked_until = CASE
                WHEN (CASE
                          WHEN locked_until IS NOT NULL AND locked_until <= unixepoch() THEN 1
                          ELSE failed_login_count + 1
                      END) >= ?2
                THEN unixepoch() + ?3
                ELSE NULL
            END,
            updated_at = unixepoch()
        WHERE id = ?1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    _ = sqlite3_bind_int(validStmt, 2, SignInLimits.maxFailedLoginsBeforeLock)
    _ = sqlite3_bind_int64(validStmt, 3, SignInLimits.lockDurationSeconds)
    _ = sqlite3_step(validStmt)
}

private func resetFailedLogins(
    _ db: OpaquePointer,
    userId: Swift.Int64,
    markLastLogin: Swift.Bool
) -> Swift.Bool {
    let sql: Swift.String
    if markLastLogin {
        sql = """
            UPDATE users
            SET failed_login_count = 0, locked_until = NULL,
                last_login_at = unixepoch(), updated_at = unixepoch()
            WHERE id = ?1;
            """
    } else {
        sql = """
            UPDATE users
            SET failed_login_count = 0, locked_until = NULL, updated_at = unixepoch()
            WHERE id = ?1;
            """
    }

    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return false
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    return sqlite3_step(validStmt) == SQLITE_DONE
}

@c internal func api_auth_sign_in(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let r else {
        return result.err("empty request pointer received")
    }
    let req = r.assumingMemoryBound(to: Request.self).pointee

    guard let ctx = req.Context else {
        return result.err("empty request context received")
    }

    // 1. CSRF & Content-Type checks
    let contentType = getHeader(ctx, "Content-Type") ?? ""
    guard contentType.lowercased().hasPrefix("application/json") else {
        sendGenericReject(ctx, status: 415, message: "content type must be application/json")
        return result.ok_ptr(nil)
    }

    let rawHost = trimASCII(getHeader(ctx, "X-Forwarded-Host") ?? getHeader(ctx, "Host") ?? "")
    let origin = getHeader(ctx, "Origin")
    guard AuthHelpers.isValidOrigin(origin: origin, host: rawHost) else {
        sendGenericReject(ctx, status: 403, message: "invalid origin")
        return result.ok_ptr(nil)
    }

    // 2. Parse JSON body: { "email": "...", "password": "..." }
    guard let rawData = req.Body.data, req.Body.len > 0 else {
        sendGenericReject(ctx, status: 400, message: "missing request body")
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

    guard case .object(let dict) = parsed,
        let emailVal = dict["email"], case .string(let rawEmail) = emailVal,
        let passVal = dict["password"], case .string(let password) = passVal
    else {
        sendGenericReject(ctx, status: 400, message: "email and password are required")
        return result.ok_ptr(nil)
    }

    let identifier = trimASCII(rawEmail)
    guard !identifier.isEmpty, identifier.count <= 254,
        !password.isEmpty, password.count <= 256
    else {
        sendGenericReject(ctx, status: 401)
        return result.ok_ptr(nil)
    }

    guard let db = Database.conn else {
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: database connection is nil")
    }

    let clientIp = extractClientIp(ctx)
    let userAgent = getHeader(ctx, "User-Agent")
    let host = rawHost.lowercased()

    // 3. IP hard block & IP rate limit
    if let ip = clientIp {
        if let blockRef = queryActiveIpBlock(db, ip: ip) {
            AuthHelpers.recordAuthEvent(
                db,
                kind: "blocked",
                usernameTried: identifier,
                ip: ip,
                userAgent: userAgent,
                detail: "ip_block:\(blockRef)"
            )
            sendBlockedReject(ctx, reference: blockRef)
            return result.ok_ptr(nil)
        }

        let recentIpFails = countRecentEventsByIp(
            db,
            kind: "sign_in_fail",
            ip: ip,
            windowSeconds: SignInLimits.ipWindowSeconds
        )
        if recentIpFails >= SignInLimits.maxIpFailuresPerWindow {
            AuthHelpers.recordAuthEvent(
                db,
                kind: "sign_in_fail",
                usernameTried: identifier,
                ip: ip,
                userAgent: userAgent,
                detail: "ip_rate_limit"
            )
            sendGenericReject(ctx, status: 429, message: "too many attempts, try again later")
            return result.ok_ptr(nil)
        }
    }

    // 4. Resolve service from Host
    guard !host.isEmpty, let service = queryServiceByHost(db, host: host) else {
        sendGenericReject(ctx, status: 403, message: "unknown or disabled service")
        return result.ok_ptr(nil)
    }

    // 5. Lookup user & verify password (always run hash verify to prevent timing enumeration)
    let userOpt = queryUserByIdentifier(db, identifier: identifier)
    let hashToVerify = userOpt?.passwordHash ?? dummyPasswordHash
    let passwordValid = AuthCrypto.verifyPassword(password, storedHash: hashToVerify)

    guard let user = userOpt else {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "sign_in_fail",
            serviceId: service.id,
            usernameTried: identifier,
            ip: clientIp,
            userAgent: userAgent,
            detail: "unknown_user"
        )
        sendGenericReject(ctx, status: 401)
        return result.ok_ptr(nil)
    }

    let now = queryUnixEpoch(db)
    if let lockedUntil = user.lockedUntil, lockedUntil > now {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "sign_in_fail",
            userId: user.id,
            serviceId: service.id,
            usernameTried: identifier,
            ip: clientIp,
            userAgent: userAgent,
            detail: "account_locked"
        )
        sendGenericReject(ctx, status: 401)
        return result.ok_ptr(nil)
    }

    guard user.status == "active" else {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "sign_in_fail",
            userId: user.id,
            serviceId: service.id,
            usernameTried: identifier,
            ip: clientIp,
            userAgent: userAgent,
            detail: "user_disabled"
        )
        sendGenericReject(ctx, status: 401)
        return result.ok_ptr(nil)
    }

    guard passwordValid else {
        recordFailedPasswordAttempt(db, userId: user.id)
        AuthHelpers.recordAuthEvent(
            db,
            kind: "sign_in_fail",
            userId: user.id,
            serviceId: service.id,
            usernameTried: identifier,
            ip: clientIp,
            userAgent: userAgent,
            detail: "bad_password"
        )
        sendGenericReject(ctx, status: 401)
        return result.ok_ptr(nil)
    }

    // 6. Post-credential checks: user hard block & service authorization
    if let blockRef = queryActiveUserBlock(db, userId: user.id) {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "blocked",
            userId: user.id,
            serviceId: service.id,
            ip: clientIp,
            userAgent: userAgent,
            detail: "user_block:\(blockRef)"
        )
        sendBlockedReject(ctx, reference: blockRef)
        return result.ok_ptr(nil)
    }

    if user.role != "admin" && !hasServiceAccess(db, userId: user.id, serviceId: service.id) {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "sign_in_fail",
            userId: user.id,
            serviceId: service.id,
            ip: clientIp,
            userAgent: userAgent,
            detail: "service_access_denied"
        )
        sendGenericReject(ctx, status: 403)
        return result.ok_ptr(nil)
    }

    // 7. Determine required steps & pre-check OTP email rate limit if OTP is immediate
    let needsPow = service.requirePow
    let needsOtp = service.requireOtp
    let issueOtpNow = !needsPow && needsOtp

    if issueOtpNow {
        let recentOtps = countRecentOtpIssued(
            db,
            userId: user.id,
            windowSeconds: SignInLimits.otpWindowSeconds
        )
        if recentOtps >= SignInLimits.maxOtpPerWindow {
            sendGenericReject(ctx, status: 429, message: "too many OTP requests, try again later")
            return result.ok_ptr(nil)
        }
    }

    // 8. Generate cryptographic tokens before starting DB transaction
    guard let flowToken = AuthCrypto.randomTokenHex(),
        let flowTokenHash = AuthCrypto.sha256Raw(flowToken)
    else {
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: failed to generate flow token")
    }

    let completeNow = !needsPow && !needsOtp
    var sessionPolicy = AuthSessionPolicy.fallback
    var authTokenOpt: Optional<Swift.String> = nil
    var authTokenHashOpt: Optional<Array<Swift.UInt8>> = nil
    var powChallengeOpt: Optional<Swift.String> = nil
    var otpCodeOpt: Optional<Swift.String> = nil
    var otpCodeHashOpt: Optional<Array<Swift.UInt8>> = nil

    if completeNow {
        sessionPolicy = AuthHelpers.loadSessionPolicy(db)
        guard let tok = AuthCrypto.randomTokenHex(),
            let hash = AuthCrypto.sha256Raw(tok)
        else {
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: failed to generate session token")
        }
        authTokenOpt = tok
        authTokenHashOpt = hash
    } else if needsPow {
        guard let challenge = AuthCrypto.randomTokenHex(byteCount: 24) else {
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: failed to generate PoW challenge")
        }
        powChallengeOpt = challenge
    } else if issueOtpNow {
        guard let code = AuthCrypto.randomOtpCode(),
            let codeHash = AuthCrypto.sha256Raw(code)
        else {
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: failed to generate OTP code")
        }
        otpCodeOpt = code
        otpCodeHashOpt = codeHash
    }

    let returnPath = extractReturnPath(ctx)

    // 9. Persist flow + session/challenge atomically
    guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: BEGIN failed: \(msg)")
    }

    guard resetFailedLogins(db, userId: user.id, markLastLogin: completeNow) else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: failed to reset login counters: \(msg)")
    }

    let flowState: Swift.String = completeNow ? "complete" : "pending"
    let insertFlowSQL: Swift.String = """
        INSERT INTO auth_flows
            (token_hash, user_id, session_id, service_id, return_url, state,
             pow_required, otp_required, ip, user_agent, expires_at, completed_at)
        VALUES
            (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, unixepoch() + ?10,
             CASE WHEN ?5 = 'complete' THEN unixepoch() ELSE NULL END)
        RETURNING id;
        """

    var flowStmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, insertFlowSQL, -1, &flowStmt, nil) == SQLITE_OK,
        let validFlowStmt = flowStmt
    else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        if let flowStmt { sqlite3_finalize(flowStmt) }
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: flow prepare failed: \(msg)")
    }

    _ = AuthHelpers.bindBlob(validFlowStmt, 1, flowTokenHash)
    _ = sqlite3_bind_int64(validFlowStmt, 2, user.id)
    _ = sqlite3_bind_int64(validFlowStmt, 3, service.id)
    _ = returnPath.withCString { sqlite3_bind_text(validFlowStmt, 4, $0, -1, sqliteTransient) }
    _ = flowState.withCString { sqlite3_bind_text(validFlowStmt, 5, $0, -1, sqliteTransient) }
    _ = sqlite3_bind_int(validFlowStmt, 6, needsPow ? 1 : 0)
    _ = sqlite3_bind_int(validFlowStmt, 7, needsOtp ? 1 : 0)
    _ = AuthHelpers.bindOptionalText(validFlowStmt, 8, clientIp)
    _ = AuthHelpers.bindOptionalText(validFlowStmt, 9, userAgent)
    _ = sqlite3_bind_int64(validFlowStmt, 10, AuthTTL.flowSeconds)

    guard sqlite3_step(validFlowStmt) == SQLITE_ROW else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sqlite3_finalize(validFlowStmt)
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: flow insert failed: \(msg)")
    }
    let flowId = sqlite3_column_int64(validFlowStmt, 0)
    sqlite3_finalize(validFlowStmt)

    AuthHelpers.recordAuthEvent(
        db,
        kind: "sign_in_ok",
        userId: user.id,
        flowId: flowId,
        serviceId: service.id,
        ip: clientIp,
        userAgent: userAgent
    )

    if completeNow, let authTokenHash = authTokenHashOpt {
        let sessSQL: Swift.String = """
            INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent)
            VALUES (?1, ?2, unixepoch() + ?3, ?4, ?5);
            """
        var sessStmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, sessSQL, -1, &sessStmt, nil) == SQLITE_OK,
            let validSessStmt = sessStmt
        else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            if let sessStmt { sqlite3_finalize(sessStmt) }
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: session prepare failed: \(msg)")
        }
        _ = AuthHelpers.bindBlob(validSessStmt, 1, authTokenHash)
        _ = sqlite3_bind_int64(validSessStmt, 2, user.id)
        _ = sqlite3_bind_int64(validSessStmt, 3, sessionPolicy.ttlSeconds)
        _ = AuthHelpers.bindOptionalText(validSessStmt, 4, clientIp)
        _ = AuthHelpers.bindOptionalText(validSessStmt, 5, userAgent)

        let rc = sqlite3_step(validSessStmt)
        sqlite3_finalize(validSessStmt)
        guard rc == SQLITE_DONE else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: session insert failed: \(msg)")
        }
    } else if let challenge = powChallengeOpt {
        let powSQL: Swift.String = """
            INSERT INTO pow_challenges (flow_id, challenge, algorithm, difficulty, expires_at)
            VALUES (?1, ?2, 'sha256', ?3, unixepoch() + ?4);
            """
        var powStmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, powSQL, -1, &powStmt, nil) == SQLITE_OK,
            let validPowStmt = powStmt
        else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            if let powStmt { sqlite3_finalize(powStmt) }
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: pow prepare failed: \(msg)")
        }
        _ = sqlite3_bind_int64(validPowStmt, 1, flowId)
        _ = challenge.withCString { sqlite3_bind_text(validPowStmt, 2, $0, -1, sqliteTransient) }
        _ = sqlite3_bind_int(validPowStmt, 3, Swift.Int32(service.powDifficulty))
        _ = sqlite3_bind_int64(validPowStmt, 4, AuthTTL.powSeconds)

        let rc = sqlite3_step(validPowStmt)
        sqlite3_finalize(validPowStmt)
        guard rc == SQLITE_DONE else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: pow insert failed: \(msg)")
        }

        AuthHelpers.recordAuthEvent(
            db,
            kind: "pow_issued",
            userId: user.id,
            flowId: flowId,
            serviceId: service.id,
            ip: clientIp,
            userAgent: userAgent
        )
    } else if let otpCodeHash = otpCodeHashOpt {
        let otpSQL: Swift.String = """
            INSERT INTO otp_challenges (flow_id, code_hash, expires_at)
            VALUES (?1, ?2, unixepoch() + ?3);
            """
        var otpStmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, otpSQL, -1, &otpStmt, nil) == SQLITE_OK,
            let validOtpStmt = otpStmt
        else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            if let otpStmt { sqlite3_finalize(otpStmt) }
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: otp prepare failed: \(msg)")
        }
        _ = sqlite3_bind_int64(validOtpStmt, 1, flowId)
        _ = AuthHelpers.bindBlob(validOtpStmt, 2, otpCodeHash)
        _ = sqlite3_bind_int64(validOtpStmt, 3, AuthTTL.otpSeconds)

        let rc = sqlite3_step(validOtpStmt)
        sqlite3_finalize(validOtpStmt)
        guard rc == SQLITE_DONE else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_sign_in: otp insert failed: \(msg)")
        }

        AuthHelpers.recordAuthEvent(
            db,
            kind: "otp_issued",
            userId: user.id,
            flowId: flowId,
            serviceId: service.id,
            ip: clientIp,
            userAgent: userAgent
        )
    }

    guard sqlite3_exec(db, "COMMIT;", nil, nil, nil) == SQLITE_OK else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: COMMIT failed: \(msg)")
    }

    // 10. Emit cookies + AuthResponse
    if completeNow, let authToken = authTokenOpt {
        let redirectUrl = buildRedirectUrl(ctx, serviceHost: service.host, path: returnPath)
        Server.addHeader(ctx, "Set-Cookie", AuthHelpers.clearFlowCookie())
        Server.addHeader(
            ctx,
            "Set-Cookie",
            AuthHelpers.buildAuthCookie(
                authToken,
                domain: cookieDomain(for: service.host),
                maxAge: sessionPolicy.cookieMaxAgeSeconds
            )
        )
        let body =
            "{\"status\":\"accept\",\"next\":\"done\",\"redirect\":\"\(AuthHelpers.escapeJSON(redirectUrl))\"}"
        sendJSON(ctx, status: 200, body: body)
    } else if let challenge = powChallengeOpt {
        Server.addHeader(ctx, "Set-Cookie", AuthHelpers.buildFlowCookie(flowToken))
        let body =
            "{\"status\":\"accept\",\"next\":\"pow\",\"pow\":{\"algorithm\":\"sha256\",\"challenge\":\"\(AuthHelpers.escapeJSON(challenge))\",\"difficulty\":\(service.powDifficulty)},\"flow\":\"\(AuthHelpers.escapeJSON(flowToken))\"}"
        sendJSON(ctx, status: 200, body: body)
    } else if let code = otpCodeOpt {
        AuthHelpers.sendOtpEmail(to: user.email, code: code, serviceName: service.name)
        Server.addHeader(ctx, "Set-Cookie", AuthHelpers.buildFlowCookie(flowToken))
        let body =
            "{\"status\":\"accept\",\"next\":\"otp\",\"otp\":{\"hint\":\"Check registered email for the OTP\"},\"flow\":\"\(AuthHelpers.escapeJSON(flowToken))\"}"
        sendJSON(ctx, status: 200, body: body)
    } else {
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_sign_in: unreachable response state")
    }

    return result.ok_ptr(nil)
}
