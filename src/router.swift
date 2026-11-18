import Cutil
import Glibc
import Server
import TestHandler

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

// TODO: Handle dynamic path resolution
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

    Server.text(req, 404, "Not Found\n")
    return result.ok_ptr(nil)
}
