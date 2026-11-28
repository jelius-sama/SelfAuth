/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

/* Example usage:
 * ```swift
 * do {
 *     let root = try JSONObject(from: try JSON.parse(utf8: utf8Buffer))
 *     guard let user: JSONObject = root.user,
 *         let ident: UInt8 = user.ident,
 *         let email: String = user.email,
 *         let roles: Array<String> = root.roles,
 *         let sessions: Array<JSONObject> = root.sessions
 *     else {
 *         // Handle invalid value error
 *     }
 *
 *     for session in sessions {
 *         if let sessionId: UInt8 = session.id {
 *             logDebug("Session ID: \(sessionId)")
 *         }
 *     }
 * } catch {
 *     // Handle parsing error
 * }
 * ```
 */
@dynamicMemberLookup
public struct JSONObject {
    enum ParseError: Error { case invalidField }
    let dict: Dictionary<Swift.String, JSONValue>

    init(from: JSONValue) throws {
        guard case .object(let dict) = from else {
            throw ParseError.invalidField
        }
        self.dict = dict
    }
    private init(dict: Dictionary<Swift.String, JSONValue>) {
        self.dict = dict
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<Swift.String> {
        guard let val = dict[key], case .string(let str) = val else {
            return nil
        }
        return str
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<UInt8> {
        guard let val = dict[key], case .integer(let n) = val else {
            return nil
        }
        return UInt8(exactly: n)
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<JSONObject> {
        guard let val = dict[key], case .object(let nested) = val else {
            return nil
        }
        return JSONObject(dict: nested)
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<Array<JSONValue>> {
        guard let val = dict[key], case .array(let items) = val else {
            return nil
        }
        return items
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<Array<Swift.String>> {
        guard let val = dict[key], case .array(let items) = val else {
            return nil
        }
        var result: Array<Swift.String> = Array.init()
        for item in items {
            guard case .string(let str) = item else { return nil }
            result.append(str)
        }
        return result
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<Array<UInt8>> {
        guard let val = dict[key], case .array(let items) = val else {
            return nil
        }
        var result: Array<UInt8> = Array.init()
        for item in items {
            guard case .integer(let n) = item, let byte = UInt8(exactly: n) else {
                return nil
            }
            result.append(byte)
        }
        return result
    }

    public subscript(dynamicMember key: Swift.String) -> Optional<Array<JSONObject>> {
        guard let val = dict[key], case .array(let items) = val else {
            return nil
        }
        var result: Array<JSONObject> = Array.init()
        for item in items {
            guard case .object(let nested) = item else {
                return nil
            }
            result.append(JSONObject(dict: nested))
        }
        return result
    }
}
