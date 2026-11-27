/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import Shim

prefix operator ~

@inlinable
prefix func ~ <T>(value: T) -> UnsafeMutablePointer<T> {
    withUnsafePointer(to: value) { UnsafeMutablePointer(mutating: $0) }
}

@inlinable
prefix func ~ <T>(value: T) -> UnsafeMutableRawPointer {
    withUnsafePointer(to: value) { UnsafeMutableRawPointer(mutating: $0) }
}

extension String: @retroactive Hashable {
    public static func == (lhs: String, rhs: String) -> Bool {
        return string.equals(~lhs, ~rhs)
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(self.len)
        if let data = self.data, self.len > 0 {
            let buffer = UnsafeRawBufferPointer(start: data, count: Int(self.len))
            hasher.combine(bytes: buffer)
        }
    }

    static func into(_ str: String) -> Swift.String {
        guard let data = str.data, str.len > 0 else {
            return ""
        }
        let buffer = UnsafeRawBufferPointer(start: data, count: Int(str.len))
        return Swift.String(decoding: buffer, as: UTF8.self)
    }
}

#if arch(x86_64)
    private struct SpilledCutilString: CVarArg {
        let data: Int
        let len: Int
        var _cVarArgEncoding: [Int] { [data, len] }
    }
#endif

// untested extensively, just eyeballed it on aarch64 specifically, not even sure if it would compile or run on amd64
extension cutil_string_namespace {
    private func withCutilVaList<R>(_ args: [Any], _ body: (CVaListPointer) -> R) -> R {
        var cArgs: [CVarArg] = []
        cArgs.reserveCapacity(args.count * 2)

        var gpUsed = 0

        for arg in args {
            if let s = arg as? String {
                #if arch(x86_64)
                    if gpUsed == 5 {
                        cArgs.append(
                            SpilledCutilString(
                                data: Int(bitPattern: s.data), len: Int(s.len)))
                        continue
                    }
                #elseif arch(arm64)
                    if gpUsed == 7 {
                        cArgs.append(0)
                        gpUsed += 1
                    }
                #endif
                cArgs.append(Int(bitPattern: s.data))
                cArgs.append(UInt(bitPattern: s.len))
                gpUsed += 2
            } else if let cArg = arg as? CVarArg {
                cArgs.append(cArg)
                if !(arg is Double || arg is Float) {
                    gpUsed += 1
                }
            }
        }

        return withVaList(cArgs, body)
    }

    func sprint(_ fmt: Swift.String, _ args: Any...) -> String {
        return withCutilVaList(args) { vaList in
            return cutil_vsprint_bridge(fmt, vaList)
        }
    }

    func fprint(_ stream: UnsafeMutablePointer<FILE>?, _ fmt: Swift.String, _ args: Any...) {
        guard let stream = stream else { return }
        var s = withCutilVaList(args) { vaList in
            return cutil_vsprint_bridge(fmt, vaList)
        }

        if s.len > 0, let data = s.data {
            fwrite(data, 1, Int(s.len), stream)
        }
        string.destroy(&s)
    }

    func print(_ fmt: Swift.String, _ args: Any...) {
        var s = withCutilVaList(args) { vaList in
            return cutil_vsprint_bridge(fmt, vaList)
        }

        if s.len > 0, let data = s.data {
            fwrite(data, 1, Int(s.len), stdout)
        }
        string.destroy(&s)
    }
}
