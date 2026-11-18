import Cutil
import Glibc
import Server

func handleRequest(req: Optional<OpaquePointer>, method: String, path: String, body: String) {
    var routingResult = Route(req: req, method: method, path: path, body: body)
    if result.is_err(&routingResult) {
        if let data = routingResult.error.data {
            withVaList([CInt(routingResult.error.len), data]) { args in
                _ = vprintf("%.*s\n", args)
            }
        }
        string.destroy(&routingResult.error)
    }
    result.destroy(&routingResult)
}

@_cdecl("main")
func main() -> Int {
    // pthread_mutex_init(&stateLock, nil)
    Server.start("0.0.0.0", 8080, handleRequest)

    return 0
}
