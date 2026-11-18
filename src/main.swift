import Cutil
import Glibc
import Server
import Handler

func handleRequest(req: Optional<OpaquePointer>, method: String, path: String, body: String) {
    var routingResult = Route(req: req, method: method, path: path, body: body)
    if result.is_err(&routingResult) {
        string.print("%S\n", routingResult.error)
        string.destroy(&routingResult.error)
    }
    result.destroy(&routingResult)
}

@_cdecl("main")
func main() -> Int {
    Handler.initialize()
    Server.start("0.0.0.0", 8080, handleRequest)

    return 0
}
