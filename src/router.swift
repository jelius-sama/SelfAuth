import Cutil
import Glibc
import Shim
import Handler

let AuthAPIPrefix = "/_selfauth/api"

enum Method: Int {
    case GET, HEAD, POST, PUT, DELETE, CONNECT, OPTIONS, TRACE, PATCH, QUERY, UNKNOWN

    @inline(__always)
    private static func equals(_ data: UnsafeRawPointer, _ len: Int, _ literal: StaticString)
        -> Bool
    {
        len == literal.utf8CodeUnitCount && memcmp(data, literal.utf8Start, len) == 0
    }

    static func from(x: String) -> Method {
        guard let data = x.data else { return .UNKNOWN }
        let len = Int(x.len)

        switch len {
        case 3:
            if equals(data, len, "GET") { return .GET }
            if equals(data, len, "PUT") { return .PUT }
        case 4:
            if equals(data, len, "POST") { return .POST }
            if equals(data, len, "HEAD") { return .HEAD }
        case 5:
            if equals(data, len, "PATCH") { return .PATCH }
            if equals(data, len, "TRACE") { return .TRACE }
            if equals(data, len, "QUERY") { return .QUERY }
        case 6:
            if equals(data, len, "DELETE") { return .DELETE }
        case 7:
            if equals(data, len, "OPTIONS") { return .OPTIONS }
            if equals(data, len, "CONNECT") { return .CONNECT }
        default:
            break
        }

        return .UNKNOWN
    }
}

struct Request {
    let Context: Optional<OpaquePointer>
    let Path: String
    let Method: Method
    let Body: String
    let Params: Optional<PathParamBox>
}

struct DynamicRouteHandle {
    var Path: String
    let Method: Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>
}

public final class PathParamBox {
    var hashmap: Dictionary<String, String> = [:]

    deinit {
        for (key, value) in hashmap {
            string.destroy(~key)
            string.destroy(~value)
        }
    }
}

@_cdecl("path_param_create")
public func createPathParam() -> Optional<UnsafeMutableRawPointer> {
    let box = PathParamBox()
    return Unmanaged.passRetained(box).toOpaque()
}

@_cdecl("path_param_insert")
public func insertPathParam(
    ctx: Optional<UnsafeMutableRawPointer>,
    key: String,
    value: String
) {
    guard let ctx = ctx else { return }

    let box = Unmanaged<PathParamBox>.fromOpaque(ctx).takeUnretainedValue()
    box.hashmap[key] = value
}

@_cdecl("path_param_get")
public func getPathParam(
    ctx: Optional<UnsafeMutableRawPointer>,
    key: UnsafePointer<CChar>,
) -> String {
    guard let ctx = ctx else { return String(data: nil, len: 0) }

    let box = Unmanaged<PathParamBox>.fromOpaque(ctx).takeUnretainedValue()
    var k = string.new(key)
    if let val = box.hashmap[k] {
        string.destroy(&k)
        return val
    } else {
        string.destroy(&k)
        return String(data: nil, len: 0)
    }
}

@_cdecl("path_param_destroy")
public func destroyPathParam(ctx: Optional<UnsafeMutableRawPointer>) {
    guard let ctx = ctx else { return }
    // Consuming the retained reference lets ARC run deinit and free the box.
    _ = Unmanaged<PathParamBox>.fromOpaque(ctx).takeRetainedValue()
}

func Route(req: Optional<OpaquePointer>, method: String, path: String, body: String) -> Result {
    let currentMethod = Method.from(x: method)
    let isAuthRequest = string.has_prefix(
        ~path, ~AuthAPIPrefix,
        StringFlags(rawValue: CUTIL_STRF_CSTR.rawValue | CUTIL_STRF_PRESERVE_SOURCE.rawValue));

    // TODO: Bring in a logger library, define runtime environment (prod/dev), and define version
    if isAuthRequest {
        string.print("[INFO] SelfAuth API Request @ [%S] %S\n", method, path)
    }

    if let routeMethods = HandleRegistry[path] {
        if let handler = routeMethods[currentMethod] {
            let r = Request(
                Context: req,
                Path: path,
                Method: currentMethod,
                Body: body,
                Params: nil
            )
            var handlerResult = handler(~r)

            if result.is_err(&handlerResult) {
                string.print("%S\n", handlerResult.error)
                string.destroy(&handlerResult.error)
            }
            result.destroy(&handlerResult)
            return result.ok_ptr(nil)
        } else {
            Server.text(req, 405, "Method Not Allowed\n")
            return result.ok_ptr(nil)
        }
    }

    for handle in DynamicHandleRegistry {
        var parsing_r = parse_dynamic_path(handle.Path, path)
        if result.is_err(&parsing_r) {
            string.destroy(&parsing_r.error)
            result.destroy(&parsing_r)
            continue
        }

        let temp = result.unwrap_ptr(&parsing_r)
        let box = Unmanaged<PathParamBox>.fromOpaque(temp!).takeRetainedValue()

        let r = Request(
            Context: req,
            Path: path,
            Method: currentMethod,
            Body: body,
            Params: box
        )
        result.destroy(&parsing_r)

        if let handler = handle.Method[currentMethod] {
            var handlerResult = handler(~r)

            if result.is_err(&handlerResult) {
                string.print("%S\n", handlerResult.error)
                string.destroy(&handlerResult.error)
            }
            result.destroy(&handlerResult)
            return result.ok_ptr(nil)
        } else {
            Server.text(req, 405, "Method Not Allowed\n")
            return result.ok_ptr(nil)
        }
    }

    if isAuthRequest {
        Server.text(req, 404, "Not Found\n")
    } else {
        let r = Request(
            Context: req,
            Path: path,
            Method: currentMethod,
            Body: body,
            Params: nil
        )
        var handlerResult = WebHandler.notFound(~r)

        if result.is_err(&handlerResult) {
            string.print("%S\n", handlerResult.error)
            string.destroy(&handlerResult.error)
        }
        result.destroy(&handlerResult)
    }

    return result.ok_ptr(nil)
}
