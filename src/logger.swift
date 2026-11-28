/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Synchronization
import EmbeddedGlibc

enum LogLevel: Int, Comparable, CaseIterable, Sendable {
    case trace = 0
    case debug
    case info
    case warn
    case error
    case fatal

    static func < (lhs: LogLevel, rhs: LogLevel) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    var name: String {
        switch self {
        case .trace: "TRACE"
        case .debug: "DEBUG"
        case .info: "INFO"
        case .warn: "WARN"
        case .error: "ERROR"
        case .fatal: "FATAL"
        }
    }

    var colorCode: String {
        switch self {
        case .trace: "\u{001B}[94m"  // bright blue
        case .debug: "\u{001B}[36m"  // cyan
        case .info: "\u{001B}[32m"  // green
        case .warn: "\u{001B}[33m"  // yellow
        case .error: "\u{001B}[31m"  // red
        case .fatal: "\u{001B}[35m"  // magenta
        }
    }
}

struct LogEvent: Sendable {
    let message: String
    let file: String
    let line: Int
    let level: LogLevel
}

struct CallbackFrequency: Sendable {
    // Number of matching events needed to trigger the callback.
    let count: Int

    // Counting-window duration.
    let window: Duration

    init(count: Int, window: Duration) {
        precondition(count > 0, "Callback frequency count must be positive")
        precondition(window > .zero, "Callback frequency window must be positive")
        self.count = count
        self.window = window
    }
}

// Configuration for the rotating file sink.
struct FileLogConfig: Sendable {
    // Rotate once the file would grow past this many bytes. Default: 2 MiB.
    let maxFileSize: Int

    // Number of rotated files to keep (path.1 is newest, path.N is oldest).
    // Anything older is deleted. 0 means "just truncate, keep no history".
    let maxBackups: Int

    init(maxFileSize: Int = 2 * 1024 * 1024, maxBackups: Int = 0) {
        precondition(maxFileSize > 0, "maxFileSize must be positive")
        precondition(maxBackups >= 0, "maxBackups must not be negative")
        self.maxFileSize = maxFileSize
        self.maxBackups = maxBackups
    }
}

typealias LogCallback = @Sendable (LogEvent) async -> Void

// Returned by addCallback/addFile. Pass it to Logger.removeCallback to unhook.
//
// It tracks callbacks that were already dispatched (detached Tasks) but have
// not finished yet, so removal can wait for them to drain. Once removal
// returns, the callback is guaranteed to never run again and any cleanup
// registered with it (e.g. fclose) has run.
final class CallbackHandle: Sendable {
    private struct State {
        var inFlight = 0
        var closed = false
        var cleanupDone = false
        var waiters: Array<CheckedContinuation<Void, Never>> = Array.init()
    }

    private let state = Mutex(State())
    private let cleanup: Optional<(@Sendable () -> Void)>

    fileprivate init(cleanup: Optional<@Sendable () -> Void>) {
        self.cleanup = cleanup
    }

    // Called by the logger right before it dispatches the callback.
    // Returns false if the handle is already closed.
    fileprivate func begin() -> Bool {
        state.withLock { state in
            guard !state.closed else { return false }
            state.inFlight += 1
            return true
        }
    }

    // Called when a dispatched callback finishes.
    fileprivate func end() {
        let waiters: Array<CheckedContinuation<Void, Never>> = state.withLock { state in
            state.inFlight -= 1
            guard state.closed, state.inFlight == 0 else { return [] }
            let pending = state.waiters
            state.waiters = Array.init()
            return pending
        }
        for waiter in waiters {
            waiter.resume()
        }
    }

    // Stop accepting new events, wait for running ones, then run cleanup once.
    fileprivate func close() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let resumeNow = state.withLock { state -> Bool in
                state.closed = true
                if state.inFlight == 0 {
                    return true
                }
                state.waiters.append(continuation)
                return false
            }
            if resumeNow {
                continuation.resume()
            }
        }

        let shouldRunCleanup = state.withLock { state -> Bool in
            guard !state.cleanupDone else { return false }
            state.cleanupDone = true
            return true
        }
        if shouldRunCleanup {
            cleanup?()
        }
    }
}

private struct CallSite: Hashable {
    let file: String
    let line: Int
}

private struct FrequencyState {
    var windowStarted: ContinuousClock.Instant
    var count: Int
    var hasTriggered: Bool
}

private struct CallbackEntry {
    let handle: CallbackHandle
    let callback: LogCallback
    let level: LogLevel
    let frequency: Optional<CallbackFrequency>
    var counters: Dictionary<CallSite, FrequencyState> = Dictionary.init()
}

private struct LoggerState {
    var level: LogLevel = .trace
    var quiet = false
    var callbacks: Array<CallbackEntry> = Array.init()
}

// Owns its FILE*: opens it by path, rotates it when it gets too big, and
// closes it on close(). Because the logger only calls close() after the
// callback is unhooked and drained, the FILE* can never be used after free.
private final class FileSink: Sendable {
    private struct FileState: @unchecked Sendable {
        var file: Optional<UnsafeMutablePointer<FILE>>
        var size: Int
    }

    private let path: String
    private let config: FileLogConfig
    private let state: Mutex<FileState>

    // Returns nil if the file cannot be opened.
    init?(path: String, config: FileLogConfig) {
        guard let file = fopen(path, "a") else { return nil }

        // Append mode: seek to the end so ftell reports the real existing size.
        fseek(file, 0, SEEK_END)
        let existing = ftell(file)

        self.path = path
        self.config = config
        self.state = Mutex(FileState(file: file, size: existing > 0 ? existing : 0))
    }

    func write(_ event: LogEvent) {
        let line = "\(event.level.name) \(event.file):\(event.line): \(event.message)\n"
        let bytes = Array(line.utf8)

        state.withLock { state in
            guard state.file != nil else { return }  // already closed

            // Rotate first if this line would push us over the limit.
            if state.size > 0, state.size + bytes.count > config.maxFileSize {
                rotate(&state)
                guard state.file != nil else { return }
            }

            guard let file = state.file else { return }
            let written = bytes.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return 0 }
                return fwrite(base, 1, buffer.count, file)
            }
            _ = fflush(file)
            state.size += written
        }
    }

    // Closes the file. Safe to call more than once.
    func close() {
        state.withLock { state in
            if let file = state.file {
                fclose(file)
                state.file = nil
            }
        }
    }

    // Called with the state lock held.
    private func rotate(_ state: inout FileState) {
        if let file = state.file {
            fclose(file)
            state.file = nil
        }

        if config.maxBackups > 0 {
            // Drop the oldest, then shift path.(i) -> path.(i+1).
            _ = unlink("\(path).\(config.maxBackups)")
            var index = config.maxBackups - 1
            while index >= 1 {
                _ = rename("\(path).\(index)", "\(path).\(index + 1)")
                index -= 1
            }
            _ = rename(path, "\(path).1")
        } else {
            _ = unlink(path)
        }

        state.file = fopen(path, "a")
        state.size = 0
    }
}

final class Logger {
    static let shared = Logger()

    private let mutex = Mutex(LoggerState())
    private let clock = ContinuousClock()

    private init() {}

    func setLevel(_ level: LogLevel) {
        mutex.withLock { state in
            state.level = level
        }
    }

    func setQuiet(_ quiet: Bool) {
        mutex.withLock { state in
            state.quiet = quiet
        }
    }

    // Adds a callback. There is no limit on how many can be registered.
    // Keep the handle and pass it to removeCallback to unhook.
    // `onRemove` runs once, after the callback is unhooked and no invocation
    // is still running. Use it to release resources the callback depends on.
    @discardableResult
    func addCallback(
        level: LogLevel = .trace,
        frequency: Optional<CallbackFrequency> = nil,
        onRemove: Optional<(@Sendable () -> Void)> = nil,
        _ callback: @escaping LogCallback
    ) -> CallbackHandle {
        let handle = CallbackHandle(cleanup: onRemove)

        mutex.withLock { state in
            state.callbacks.append(
                CallbackEntry(
                    handle: handle,
                    callback: callback,
                    level: level,
                    frequency: frequency
                )
            )
        }

        return handle
    }

    // Unhooks a callback. Order of operations:
    //   1. remove it from the list, so no new events get dispatched to it
    //   2. wait for invocations that were already dispatched to finish
    //   3. run its onRemove cleanup (e.g. close the FILE*)
    // After this returns, the callback is never called again.
    //
    // Don't await this from inside the callback being removed: it would wait
    // for itself. Safe to call more than once.
    func removeCallback(_ handle: CallbackHandle) async {
        mutex.withLock { state in
            state.callbacks.removeAll { $0.handle === handle }
        }
        await handle.close()
    }

    fileprivate func log(
        _ level: LogLevel,
        file: String,
        line: Int,
        message: String
    ) {
        let event = LogEvent(
            message: message,
            file: file,
            line: line,
            level: level
        )

        // Update counters and select callbacks while holding the lock.
        // The callbacks themselves run after the lock is released.
        // handle.begin() is called here, under the lock, so an entry that has
        // been removed can never be selected after removeCallback started.
        let callbacksToRun: Array<(LogCallback, CallbackHandle)> = mutex.withLock { state in
            if !state.quiet && level >= state.level {
                let reset = "\u{001B}[0m"
                print("\(level.colorCode)\(level.name)\(reset) \(file):\(line): \(message)")
            }

            let now = clock.now
            var selected: Array<(LogCallback, CallbackHandle)> = Array.init()

            for index in state.callbacks.indices {
                guard level >= state.callbacks[index].level else {
                    continue
                }

                if shouldTrigger(
                    entry: &state.callbacks[index],
                    event: event,
                    now: now
                ), state.callbacks[index].handle.begin() {
                    selected.append(
                        (state.callbacks[index].callback, state.callbacks[index].handle))
                }
            }

            return selected
        }

        // Task creation is asynchronous
        for (callback, handle) in callbacksToRun {
            Task.detached {
                await callback(event)
                handle.end()
            }
        }
    }

    private func shouldTrigger(
        entry: inout CallbackEntry,
        event: LogEvent,
        now: ContinuousClock.Instant
    ) -> Bool {
        guard let frequency = entry.frequency else {
            return true
        }

        let site = CallSite(file: event.file, line: event.line)

        guard var counter = entry.counters[site] else {
            entry.counters[site] = FrequencyState(
                windowStarted: now,
                count: 1,
                hasTriggered: frequency.count <= 1
            )
            return frequency.count <= 1
        }

        if counter.windowStarted.duration(to: now) >= frequency.window {
            // The old window expired; begin a new one.
            counter = FrequencyState(
                windowStarted: now,
                count: 1,
                hasTriggered: frequency.count <= 1
            )
            entry.counters[site] = counter
            return frequency.count <= 1
        }

        counter.count += 1

        guard !counter.hasTriggered, counter.count >= frequency.count else {
            entry.counters[site] = counter
            return false
        }

        counter.hasTriggered = true
        entry.counters[site] = counter
        return true
    }

    // Logs to a file at `path`, rotating when it exceeds config.maxFileSize.
    // The logger owns the FILE*: removeCallback(handle) unhooks the callback,
    // waits for in-flight writes, and only then closes the file.
    // Returns nil only if the file can't be opened.
    @discardableResult
    func addFile(
        path: String,
        level: LogLevel = .trace,
        config: FileLogConfig = FileLogConfig()
    ) -> Optional<CallbackHandle> {
        guard let sink = FileSink(path: path, config: config) else {
            return nil
        }

        return addCallback(
            level: level,
            onRemove: { sink.close() }
        ) { event in
            sink.write(event)
        }
    }
}

func log(
    _ level: LogLevel,
    _ items: Any...,
    file: String = #fileID,
    line: Int = #line
) {
    let message = items.map { String(describing: $0) }.joined(separator: " ")
    Logger.shared.log(level, file: file, line: line, message: message)
}

func logTrace(_ items: Any..., file: String = #fileID, line: Int = #line) {
    Logger.shared.log(
        .trace, file: file, line: line,
        message: items.map { String(describing: $0) }.joined(separator: " "))
}

func logDebug(_ items: Any..., file: String = #fileID, line: Int = #line) {
    Logger.shared.log(
        .debug, file: file, line: line,
        message: items.map { String(describing: $0) }.joined(separator: " "))
}

func logInfo(_ items: Any..., file: String = #fileID, line: Int = #line) {
    Logger.shared.log(
        .info, file: file, line: line,
        message: items.map { String(describing: $0) }.joined(separator: " "))
}

func logWarn(_ items: Any..., file: String = #fileID, line: Int = #line) {
    Logger.shared.log(
        .warn, file: file, line: line,
        message: items.map { String(describing: $0) }.joined(separator: " "))
}

func logError(_ items: Any..., file: String = #fileID, line: Int = #line) {
    Logger.shared.log(
        .error, file: file, line: line,
        message: items.map { String(describing: $0) }.joined(separator: " "))
}

func logFatal(_ items: Any..., file: String = #fileID, line: Int = #line) {
    Logger.shared.log(
        .fatal, file: file, line: line,
        message: items.map { String(describing: $0) }.joined(separator: " "))
}
