import Cutil
import Glibc
import Server
import TestHandler

extension String: @retroactive Hashable {
    public static func == (lhs: String, rhs: String) -> Bool {
        withUnsafePointer(to: lhs) { lhsPtr in
            withUnsafePointer(to: rhs) { rhsPtr in
                string.equals(lhsPtr, rhsPtr)
            }
        }
    }

    public func hash(into hasher: inout Hasher) {
        let buffer = UnsafeRawBufferPointer(start: self.data, count: Int(self.len))
        hasher.combine(bytes: buffer)
    }
}

struct Handle: Hashable {
    let Path: String
    let Method: String
}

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

public struct Request {
    let Context: Optional<OpaquePointer>
    let Path: String
    let Method: Method
    let Body: String
}

let HandleRegistry: Dictionary<Handle, (Optional<UnsafeMutableRawPointer>) -> Result> = [
    Handle(
        Path: string.new("/"),
        Method: string.new("GET")
    ): TestHandler.get,
    Handle(
        Path: string.new("/"),
        Method: string.new("POST")
    ): TestHandler.post,
]

// TODO: Handle dynamic path resolution
func Route(req: Optional<OpaquePointer>, method: String, path: String, body: String) -> Result {
    let currentHandle = Handle(
        Path: path,
        Method: method
    )

    if let handler = HandleRegistry[currentHandle] {
        let currentMethod = Method.from(x: currentHandle.Method)
        var r = Request(
            Context: req,
            Path: currentHandle.Path,
            Method: currentMethod,
            Body: body
        )
        var handlerResult = handler(&r)

        if result.is_err(&handlerResult) {
            print(handlerResult.error)
            string.destroy(&handlerResult.error)
        }
        result.destroy(&handlerResult)
        return result.ok_ptr(nil)
    }

    // TODO: Handle this case
    // Server.text(req, 405, "Method Not Allowed\n")
    // return result.ok_ptr(nil)

    Server.text(req, 404, "Not Found\n")
    return result.err("handler could not be found, served 404")
}
