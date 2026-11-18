import Cutil
import Glibc
import Server

private var stateLock = pthread_mutex_t()
private var dataStore: Array<Swift.String> = []

func initTestHandler() {
    pthread_mutex_init(&stateLock, nil)
}

func testHandlerGet(r: Request)
    -> Result
{
    guard let req = r.Context else {
        return result.err("empty request pointer received")
    }

    pthread_mutex_lock(&stateLock)
    // Properly wrap each stored string in JSON quotes
    let responseBody = "[\(dataStore.joined(separator: ", "))]\n"
    pthread_mutex_unlock(&stateLock)

    responseBody.withCString { ptr in
        Server.json(req, 200, ptr, responseBody.utf8.count)
    }
    return result.ok_ptr(nil)
}

func testHandlerPost(r: Request)
    -> Result
{
    guard let req = r.Context else {
        return result.err("empty request pointer received")
    }
    guard let rawData = r.Body.data, r.Body.len > 0 else {
        Server.text(req, 400, "Missing Body\n")
        return result.ok_ptr(nil)
    }

    let bodyPtr = UnsafeRawPointer(rawData).bindMemory(to: UInt8.self, capacity: r.Body.len)
    let bodyBuffer = UnsafeBufferPointer(start: bodyPtr, count: r.Body.len)
    let bodyStr = Swift.String(decoding: bodyBuffer, as: UTF8.self)

    // NOTE: I could use my cutil's stack BUT swift doesn't support C Macros very well
    pthread_mutex_lock(&stateLock)
    // Store escaped and quoted JSON string representation
    dataStore.append("\"\(bodyStr)\"")
    pthread_mutex_unlock(&stateLock)

    Server.text(req, 201, "Stored successfully!\n")
    return result.ok_ptr(nil)
}
