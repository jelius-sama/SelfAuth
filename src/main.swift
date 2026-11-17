import Cutil
import Glibc
import Server

private var stateLock = pthread_mutex_t()
private var dataStore: Array<Swift.String> = []

func handleRequest(
    req: OpaquePointer?, method: String, path: String, body: String
) {
    guard let req = req else { return }
    guard memcmp(path.data, "/", 1) == 0 else {
        server_send_text(req, 404, "Not Found\n")
        return
    }

    if method.len == 3 && memcmp(method.data, "GET", 3) == 0 {
        pthread_mutex_lock(&stateLock)
        // Properly wrap each stored string in JSON quotes
        let responseBody = "[\(dataStore.joined(separator: ", "))]\n"
        pthread_mutex_unlock(&stateLock)

        responseBody.withCString { ptr in
            server_send_json(req, 200, ptr, responseBody.utf8.count)
        }
        return
    }

    if method.len == 4 && memcmp(method.data, "POST", 4) == 0 {
        guard let rawData = body.data, body.len > 0 else {
            server_send_text(req, 400, "Missing Body\n")
            return
        }

        let bodyPtr = UnsafeRawPointer(rawData).bindMemory(to: UInt8.self, capacity: body.len)
        let bodyBuffer = UnsafeBufferPointer(start: bodyPtr, count: body.len)
        let bodyStr = Swift.String(decoding: bodyBuffer, as: UTF8.self)

        // NOTE: I could use my cutil's stack BUT swift doesn't support C Macros very well
        pthread_mutex_lock(&stateLock)
        // Store escaped and quoted JSON string representation
        dataStore.append("\"\(bodyStr)\"")
        pthread_mutex_unlock(&stateLock)

        server_send_text(req, 201, "Stored successfully!\n")
        return
    }

    server_send_text(req, 405, "Method Not Allowed\n")
}

@_cdecl("main")
func main() -> Int {
    pthread_mutex_init(&stateLock, nil)
    print("facil.io Foundation-Free Server listening on http://localhost:8080/")
    server_start("8080", handleRequest)
    return 0
}
