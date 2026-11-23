import Cutil
import Glibc
import Shim
import Handler
import Dispatch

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
    Logger.shared.setLevel(.info)

    guard
        let fileHandle = Logger.shared.addFile(
            path: "/tmp/SelfAuth.log",
            level: .info,
            config: FileLogConfig(maxFileSize: 5 * 1024 * 1024),
        )
    else {
        fatalError("Could not open /tmp/SelfAuth.log")
    }

    Handler.initialize()
    Server.start("0.0.0.0", 8080, handleRequest)

    // Unhook first. This waits for in-flight writes, then closes the file.
    let done = DispatchSemaphore(value: 0)
    Task.detached {
        await Logger.shared.removeCallback(fileHandle)
        done.signal()
    }
    done.wait()

    return 0
}
