import Cutil
import Glibc
import Server
import TestHandler

@_silgen_name("parse_dynamic_path")
func parse_dynamic_path(_ dynamic_p: String, _ static_p: String) -> Result

enum Method: Int {
    // add more http methods
    case GET, POST, DELETE, UPDATE, QUERY, UNKNOWN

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
}

let HandleRegistry:
    Dictionary<String, Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>> = [
        string.new("/"): [
            Method.GET: TestHandler.get,
            Method.POST: TestHandler.post,
        ]
    ]

struct DynamicRouteHandle {
    var Path: String
    let Method: Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>
}

let DynamicHandleRegistry: Array<DynamicRouteHandle> = [
    DynamicRouteHandle(
        Path: string.new("/api/{test}/hello"),
        Method: [
            Method.GET: TestHandler.get
        ])
]

func Route(req: Optional<OpaquePointer>, method: String, path: String, body: String) -> Result {
    let currentMethod = Method.from(x: method)

    if let routeMethods = HandleRegistry[path] {
        if let handler = routeMethods[currentMethod] {
            var r = Request(
                Context: req,
                Path: path,
                Method: currentMethod,
                Body: body
            )
            var handlerResult = handler(&r)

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

        var r = Request(
            Context: req,
            Path: result.unwrap_str(&parsing_r),  // TODO: We need to get the path parameters rather than a full path which we already have
            Method: currentMethod,
            Body: body
        )
        result.destroy(&parsing_r)

        if let handler = handle.Method[currentMethod] {
            var handlerResult = handler(&r)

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
