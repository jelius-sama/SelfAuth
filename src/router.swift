import Cutil
import Glibc
import Shim
import TestHandler

enum Method: Int {
    // TODO: add more http methods
    case GET, POST, DELETE, UPDATE, QUERY, UNKNOWN

    // TODO: Complete it
    static func from(x: String) -> Method {
        repeat {
            var temp: String = string.new("GET")
            let equals = memcmp(x.data, temp.data, x.len) == 0
            string.destroy(&temp)
            if equals {
                return Method.GET
            }
        } while (false);
        repeat {
            var temp: String = string.new("POST")
            let equals = memcmp(x.data, temp.data, x.len) == 0
            string.destroy(&temp)
            if equals {
                return Method.POST
            }
        } while (false);
        return Method.UNKNOWN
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
    let box = Unmanaged<PathParamBox>.fromOpaque(ctx).takeRetainedValue()

    for (key, value) in box.hashmap {
        var (k, v) = (key, value)
        string.destroy(&k)
        string.destroy(&v)
    }

    Unmanaged<PathParamBox>.fromOpaque(ctx).release()
}

func Route(req: Optional<OpaquePointer>, method: String, path: String, body: String) -> Result {
    let currentMethod = Method.from(x: method)

    if let routeMethods = HandleRegistry[path] {
        if let handler = routeMethods[currentMethod] {
            var r = Request(
                Context: req,
                Path: path,
                Method: currentMethod,
                Body: body,
                Params: nil
            )
            var handlerResult = withUnsafeMutablePointer(to: &r) { ptr in
                handler(UnsafeMutableRawPointer(ptr))
            }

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

        var r = Request(
            Context: req,
            Path: path,
            Method: currentMethod,
            Body: body,
            Params: box
        )
        result.destroy(&parsing_r)

        if let handler = handle.Method[currentMethod] {
            var handlerResult = withUnsafeMutablePointer(to: &r) { ptr in
                handler(UnsafeMutableRawPointer(ptr))
            }

            for (key, value) in box.hashmap {
                var (k, v) = (key, value)
                string.destroy(&k)
                string.destroy(&v)
            }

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

    Server.text(req, 404, "Not Found\n")
    return result.ok_ptr(nil)
}
