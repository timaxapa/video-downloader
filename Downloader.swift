import SwiftUI
import AppKit
import CryptoKit
import Security
import Network
import QuickLookThumbnailing
import UniformTypeIdentifiers

struct SOCKSProxy {
    let host: String
    let port: UInt16
    let username: String
    let password: String

    init(endpoint: String, username: String, password: String) throws {
        let address = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let pattern = #"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})$"#
        guard address.range(of: pattern, options: .regularExpression) != nil,
              let separator = address.lastIndex(of: ":"),
              let port = UInt16(address[address.index(after: separator)...]), port > 0 else {
            throw Self.error("Enter a host and a port from 1 to 65535, such as proxy.example.com:1080.")
        }
        let host = String(address[..<separator]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if host.contains(":") {
            var ip = in6_addr()
            guard inet_pton(AF_INET6, host, &ip) == 1 else { throw Self.error("Enter a valid IPv6 address in brackets.") }
        }
        guard !username.isEmpty || password.isEmpty else { throw Self.error("Enter a username for this password.") }
        guard username.utf8.count <= 255, password.utf8.count <= 255 else { throw Self.error("SOCKS5 credentials must fit within 255 bytes per field.") }
        self.host = host
        self.port = port
        self.username = username
        self.password = password
    }

    static func error(_ text: String) -> NSError {
        NSError(domain: "SOCKSProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }

    var address: String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        let user = username.addingPercentEncoding(withAllowedCharacters: allowed)!
        let secret = password.addingPercentEncoding(withAllowedCharacters: allowed)!
        let auth = username.isEmpty ? "" : user + ":" + secret + "@"
        return "socks5h://" + auth + (host.contains(":") ? "[" + host + "]" : host) + ":" + String(port)
    }

    func apply(to configuration: URLSessionConfiguration) {
        if #available(macOS 14, *) {
            let proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!))
            if !username.isEmpty { proxy.applyCredential(username: username, password: password) }
            configuration.proxyConfigurations = [proxy]
        } else {
            var settings: [String: Any] = ["SOCKSEnable": 1, "SOCKSProxy": host, "SOCKSPort": Int(port)]
            if !username.isEmpty {
                settings[kCFStreamPropertySOCKSUser as String] = username
                settings[kCFStreamPropertySOCKSPassword as String] = password
            }
            configuration.connectionProxyDictionary = settings
        }
    }
}

enum ProxyPassword {
    private static let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "local.video-downloader.socks5",
        kSecAttrAccount as String: "configured-proxy"
    ]
    private static func check(_ code: OSStatus) throws {
        guard code == errSecSuccess else {
            throw SOCKSProxy.error((SecCopyErrorMessageString(code, nil) as String?) ?? "Keychain error \(code)")
        }
    }
    static func read() throws -> String {
        var request = query
        request[kSecReturnData as String] = true
        var item: CFTypeRef?
        let code = SecItemCopyMatching(request as CFDictionary, &item)
        if code == errSecItemNotFound { return "" }
        try check(code)
        guard let data = item as? Data, let value = String(data: data, encoding: .utf8) else { throw SOCKSProxy.error("Could not read the proxy password.") }
        return value
    }
    static func save(_ value: String) throws {
        if value.isEmpty {
            let code = SecItemDelete(query as CFDictionary)
            if code != errSecItemNotFound { try check(code) }
            return
        }
        let data = [kSecValueData as String: Data(value.utf8)]
        let code = SecItemUpdate(query as CFDictionary, data as CFDictionary)
        if code == errSecItemNotFound {
            try check(SecItemAdd(query.merging(data) { _, rhs in rhs } as CFDictionary, nil))
        } else { try check(code) }
    }
}

enum VideoFilename {
    static let replacements = [
        ("[^A-Za-z0-9Ѐ-ҁҊ-ԯᲀ-ᲊᴫᵸꙀ-ꙮꙿ-ꚝ𞀰-𞁭 _-]+", " "),
        (" +", " "),
        ("^[ _-]+|[ _-]+$", ""),
        ("^$", "Video")
    ]

    static var metadataArguments: [String] {
        var args = ["--parse-metadata", "%(channel|Video)s - %(title|Video)s:%(clean_stem)s",
                    "--parse-metadata", "%(id)s:%(clean_id)s",
                    "--parse-metadata", "%(playlist_title,playlist,playlist_id|)s:%(playlist_folder)s",
                    "--parse-metadata", "%(playlist_id|)s:%(folder_id)s"]
        for (pattern, replacement) in replacements {
            args += ["--replace-in-metadata", "clean_stem,clean_id", pattern, replacement]
            if pattern != "^$" {
                args += ["--replace-in-metadata", "playlist_folder,folder_id", pattern, replacement]
            }
        }
        return args
    }
}

enum DownloadTool {
    static let format = "bv*[ext=mp4]+ba[ext=m4a]/b[ext=mp4] / bv*+ba/b"

    static func configure(_ process: Process, job: Job, args: inout [String]) throws {
        let candidates = [NSHomeDirectory() + "/Downloads/Downloader/yt-dlp_macos", "/opt/homebrew/bin/yt-dlp", "/usr/local/bin/yt-dlp"]
        guard let binary = candidates.first(where: FileManager.default.isExecutableFile(atPath:)) else {
            throw NSError(domain: "Downloader", code: 1, userInfo: [NSLocalizedDescriptionKey: "Install yt-dlp or restore ~/Downloads/Downloader/yt-dlp_macos."])
        }
        args += ["--cookies-from-browser", job.cookieBrowser]
        process.executableURL = URL(fileURLWithPath: binary)
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + (env["PATH"] ?? "/usr/bin:/bin")
        env["PYTHONUNBUFFERED"] = "1"
        process.environment = env
        let proxyInput = Pipe()
        if let proxy = job.proxy {
            args += ["--config-locations", "-", "--legacy-server-connect"]
            process.standardInput = proxyInput
            // Credentials stay off the command line. The bounded, encoded URL fits in the pipe.
            proxyInput.fileHandleForWriting.write(Data(("--proxy " + proxy.address + "\n").utf8))
            proxyInput.fileHandleForWriting.closeFile()
        } else { args += ["--proxy", ""] }
    }


}

struct Job: Identifiable {
    let id = UUID()
    let url: URL
    let destination: URL
    var quality: Int
    var readyAt: Date
    let proxy: SOCKSProxy?
    var cookieBrowser = "firefox"
    var playlistIndex: Int?
    var extractedPreview: URL?
    var preview: URL? {
        if let extractedPreview { return extractedPreview }
        let host = url.host?.lowercased() ?? ""
        let parts = url.path.split(separator: "/").map(String.init)
        let id: String?
        if host == "youtu.be" { id = parts.first }
        else if host == "youtube.com" || host.hasSuffix(".youtube.com") {
            if url.path == "/watch" {
                id = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "v" }?.value
            } else if parts.count == 2 && ["shorts", "embed", "live"].contains(parts[0]) {
                id = parts[1]
            } else { id = nil }
        } else { id = nil }
        guard let id, id.range(of: "^[A-Za-z0-9_-]{11}$", options: .regularExpression) != nil else { return nil }
        return URL(string: "https://i.ytimg.com/vi/\(id)/mqdefault.jpg")
    }
    var title: String?
    var status = "Queued"
    var speed = "—"
    var eta = "—"
    var progress: Double?
    var detail = ""
}

struct FileDetails: Equatable {
    let kind: String
    let size: Int?
    let modified: Date?

    init(_ url: URL) {
        let values = try? url.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
        kind = url.hasDirectoryPath ? "Folder" : (UTType(filenameExtension: url.pathExtension)?.localizedDescription ?? "File")
        size = url.hasDirectoryPath ? nil : values?.fileSize
        modified = values?.contentModificationDate
    }

    var summary: String {
        var parts = [kind]
        if let size { parts.append(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)) }
        if let modified { parts.append("Modified " + modified.formatted(date: .abbreviated, time: .shortened)) }
        return parts.joined(separator: "  ·  ")
    }
}

protocol FileListing: AnyObject {
    var files: [URL] { get }
    var details: [URL: FileDetails] { get }
    var selectedFiles: [URL] { get set }
    var sortKey: String { get }
    var ascending: Bool { get }
    func sortFiles(by key: String, ascending: Bool)
    func navigate(_ url: URL)
    func moveFiles(_ sources: [URL], into target: URL)
}

extension FileListing {
    func ordered(_ entries: [URL]) -> [URL] {
        entries.sorted { lhs, rhs in
            if lhs.hasDirectoryPath != rhs.hasDirectoryPath { return lhs.hasDirectoryPath }
            if sortKey == "size" {
                let left = details[lhs]?.size ?? -1
                let right = details[rhs]?.size ?? -1
                if left != right { return ascending ? left < right : left > right }
            } else if sortKey == "modified" {
                let left = details[lhs]?.modified ?? .distantPast
                let right = details[rhs]?.modified ?? .distantPast
                if left != right { return ascending ? left < right : left > right }
            }
            let order = lhs.lastPathComponent.localizedStandardCompare(rhs.lastPathComponent)
            return ascending ? order == .orderedAscending : order == .orderedDescending
        }
    }

}

final class Library: ObservableObject, FileListing {
    @Published var folder = UserDefaults.standard.url(forKey: "destination") ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads/YouTube") {
        didSet { UserDefaults.standard.set(folder, forKey: "destination") }
    }
    @Published var jobs: [Job] = []
    var unfinishedCount: Int { jobs.filter { $0.status != "Downloaded" && $0.status != "Canceled" }.count }
    @Published private(set) var folderVideoBytes: Int64?
    @Published private(set) var sizeIsPartial = false
    private var sizeTask: Task<Void, Never>?
    private var sizeFolder: URL?
    private var scanID = UUID()

    private func refreshVideoSize() {
        let root = folder
        if sizeFolder != root {
            sizeTask?.cancel()
            folderVideoBytes = nil
            sizeIsPartial = false
        } else if sizeTask != nil { return }
        sizeFolder = root
        let id = UUID()
        scanID = id
        sizeTask = Task.detached(priority: .utility) { [weak self] in
            var bytes: Int64 = 0
            var partial = false
            let keys: Set<URLResourceKey> = [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey]
            let extensions: Set<String> = ["mp4", "m4v", "mov", "webm", "mkv", "avi", "flv", "ts", "m2ts", "mpeg", "mpg", "ogv", "3gp"]
            if let items = FileManager.default.enumerator(at: root, includingPropertiesForKeys: Array(keys),
                    options: [.skipsHiddenFiles, .skipsPackageDescendants], errorHandler: { _, _ in partial = true; return true }) {
                while let url = items.nextObject() as? URL {
                    if Task.isCancelled { return }
                    guard !url.hasDirectoryPath else { continue }
                    let ext = url.pathExtension.lowercased()
                    guard extensions.contains(ext) || UTType(filenameExtension: ext)?.conforms(to: .movie) == true else { continue }
                    do {
                        let values = try url.resourceValues(forKeys: keys)
                        if values.isRegularFile == true && values.isSymbolicLink != true {
                            if let size = values.fileSize { bytes += Int64(size) } else { partial = true }
                        }
                    } catch { partial = true }
                }
            } else { partial = true }
            let result = (bytes, partial)
            await MainActor.run { [weak self] in
                guard let self, self.scanID == id else { return }
                self.folderVideoBytes = result.0
                self.sizeIsPartial = result.1
                self.sizeTask = nil
            }
        }
    }
    @Published var details: [URL: FileDetails] = [:]
    @Published var files: [URL] = []
    @Published var selectedFiles: [URL] = []
    @Published var folderError = ""
    @Published var notice = ""
    @Published var cookieBrowser = UserDefaults.standard.string(forKey: "cookieBrowser") ?? "firefox" {
        didSet { UserDefaults.standard.set(cookieBrowser, forKey: "cookieBrowser") }
    }
    private let discoveryQueue = DispatchQueue(label: "playlist-discovery", qos: .utility)
    @Published var quality = UserDefaults.standard.object(forKey: "quality") as? Int ?? 1080 { didSet { UserDefaults.standard.set(quality, forKey: "quality") } }
    @Published var proxy = UserDefaults.standard.bool(forKey: "proxy") { didSet { UserDefaults.standard.set(proxy, forKey: "proxy") } }
    @Published var proxyEndpoint = UserDefaults.standard.string(forKey: "proxyEndpoint") ?? "127.0.0.1:10808"
    @Published var proxyUsername = UserDefaults.standard.string(forKey: "proxyUsername") ?? ""
    @Published var parallelLimit = min(4, max(1, UserDefaults.standard.object(forKey: "parallelDownloads") as? Int ?? 2)) {
        didSet {
            UserDefaults.standard.set(parallelLimit, forKey: "parallelDownloads")
            next()
        }
    }

    private(set) var sortKey = UserDefaults.standard.string(forKey: "downloadsSortColumn") ?? "name"
    private(set) var ascending = UserDefaults.standard.object(forKey: "downloadsSortAscending") as? Bool ?? true

    func sortFiles(by key: String, ascending: Bool) {
        guard ["name", "size", "modified"].contains(key) else { return }
        sortKey = key
        self.ascending = ascending
        UserDefaults.standard.set(key, forKey: "downloadsSortColumn")
        UserDefaults.standard.set(ascending, forKey: "downloadsSortAscending")
        files = ordered(files)
    }

    func refresh() {
        do {
            let entries = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey], options: [.skipsHiddenFiles])
            let snapshot = Dictionary(uniqueKeysWithValues: entries.map { ($0, FileDetails($0)) })
            if details != snapshot { details = snapshot }
            refreshVideoSize()
            files = ordered(entries)
            folderError = ""
        } catch {
            details = [:]
            sizeTask?.cancel()
            sizeTask = nil
            scanID = UUID()
            sizeIsPartial = false
            folderVideoBytes = 0
            files = []
            folderError = (error as NSError).code == NSFileReadNoSuchFileError ? "" : error.localizedDescription
        }
        selectedFiles = selectedFiles.filter { files.contains($0) }
    }

    @Published private(set) var backHistory: [URL] = []
    @Published private(set) var forwardHistory: [URL] = []

    func goBack() {
        guard let target = backHistory.popLast() else { return }
        forwardHistory.append(folder)
        showFolder(target)
    }

    func goForward() {
        guard let target = forwardHistory.popLast() else { return }
        backHistory.append(folder)
        showFolder(target)
    }

    func navigate(_ url: URL) {
        guard url.standardizedFileURL.path != folder.standardizedFileURL.path else { return }
        backHistory.append(folder)
        forwardHistory.removeAll()
        showFolder(url)
    }

    private func showFolder(_ url: URL) {
        selectedFiles = []
        folder = url.standardizedFileURL
        refresh()
    }

    func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.directoryURL = folder
        panel.prompt = "Use Folder"
        if panel.runModal() == .OK, let url = panel.url { navigate(url) }
    }

    func createFolder(_ name: String) throws {
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !name.contains("/"), ![".", ".."].contains(name) else {
            throw NSError(domain: "Downloader", code: 2, userInfo: [NSLocalizedDescriptionKey: "Enter a folder name without a slash."])
        }
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        try fm.createDirectory(at: folder.appendingPathComponent(name), withIntermediateDirectories: false)
        refresh()
    }

    func moveFiles(_ sources: [URL], into target: URL) {
        var failures: [String] = []
        for source in sources {
            do {
                try FileManager.default.moveItem(at: source, to: target.appendingPathComponent(source.lastPathComponent))
            } catch { failures.append("\(source.lastPathComponent): \(error.localizedDescription)") }
        }
        notice = failures.joined(separator: "\n")
        refresh()
    }

    var bluetoothFiles: [URL] {
        selectedFiles.filter { !$0.hasDirectoryPath }
    }

    func sendViaBluetooth() {
        let files = bluetoothFiles
        guard !files.isEmpty else { return }
        let workspace = NSWorkspace.shared
        let bundledApp = URL(fileURLWithPath: "/System/Applications/Utilities/Bluetooth File Exchange.app")
        guard let app = workspace.urlForApplication(withBundleIdentifier: "com.apple.BluetoothFileExchange")
            ?? (FileManager.default.fileExists(atPath: bundledApp.path) ? bundledApp : nil) else {
            notice = "Bluetooth File Exchange could not be found on this Mac."
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        workspace.open(files, withApplicationAt: app, configuration: configuration) { _, error in
            if let error {
                DispatchQueue.main.async { self.notice = "Bluetooth File Exchange: " + error.localizedDescription }
            }
        }
    }

    func shareViaAirDrop() {
        let items = selectedFiles
        guard !items.isEmpty else { return }
        guard let service = NSSharingService(named: .sendViaAirDrop),
              service.canPerform(withItems: items) else {
            notice = "AirDrop is unavailable for this selection."
            return
        }
        service.perform(withItems: items)
    }

    func trash(_ selection: [URL]) {
        var failures: [String] = []
        for file in selection where files.contains(file) {
            do { try FileManager.default.trashItem(at: file, resultingItemURL: nil) }
            catch { failures.append("\(file.lastPathComponent): \(error.localizedDescription)") }
        }
        selectedFiles = []
        notice = failures.joined(separator: "\n")
        refresh()
    }

    func paste() {
        let board = NSPasteboard.general
        let input = board.string(forType: .string) ?? board.string(forType: .URL) ?? ""
        let parts = input.split(whereSeparator: { $0.isWhitespace })
        let urls = parts.compactMap { token -> URL? in
            guard let url = URL(string: String(token)), ["http","https"].contains(url.scheme?.lowercased() ?? ""), url.host?.isEmpty == false else { return nil }
            return url
        }
        notice = urls.isEmpty ? "Copy a video link, then paste it here." : urls.count < parts.count ? "Skipped text that wasn’t a web link." : ""
        guard !urls.isEmpty else { return }
        do {
            let settings = proxy ? try SOCKSProxy(endpoint: proxyEndpoint, username: proxyUsername,
                password: proxyUsername.isEmpty ? "" : ProxyPassword.read()) : nil
            let readyAt = Date().addingTimeInterval(5)
            let added = urls.map { Job(url: $0, destination: folder, quality: quality, readyAt: readyAt, proxy: settings, cookieBrowser: cookieBrowser, status: "Reading link…") }
            jobs.append(contentsOf: added)
            for job in added { discover(job) }

        } catch { notice = error.localizedDescription; return }
        next()
    }

    private func discover(_ job: Job) {
        discoveryQueue.async {
            let process = Process()
            let output = Pipe()
            let errors = Pipe()
            do {
                var args = ["--flat-playlist", "--yes-playlist", "--dump-single-json", "--no-warnings"]
                try DownloadTool.configure(process, job: job, args: &args)
                process.arguments = args + ["--", job.url.absoluteString]
                process.standardOutput = output
                process.standardError = errors
                try process.run()
                let errorData = DispatchWorkItem {
                    _ = errors.fileHandleForReading.readDataToEndOfFile()
                }
                DispatchQueue.global(qos: .utility).async(execute: errorData)
                let data = output.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                guard let info = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                let ready = Date().addingTimeInterval(5)
                let items: [Job]
                if let entries = info["entries"] as? [Any] {
                    func clean(_ input: String, limit: Int) -> String {
                        var value = input
                        for (pattern, replacement) in VideoFilename.replacements.dropLast() {
                            value = value.replacingOccurrences(of: pattern, with: replacement, options: .regularExpression)
                        }
                        return String(decoding: value.utf8.prefix(limit), as: UTF8.self)
                            .trimmingCharacters(in: CharacterSet(charactersIn: "� "))
                    }
                    let name = clean(info["title"] as? String ?? "", limit: 140)
                    let id = clean(info["id"] as? String ?? "", limit: 80)
                    let folderName = (name.isEmpty ? "Playlist" : name) + (id.isEmpty ? "" : " [" + id + "]")
                    let destination = job.destination.appendingPathComponent(folderName, isDirectory: true)
                    items = entries.enumerated().map { offset, raw in
                        let entry = raw as? [String: Any] ?? [:]
                        let link = [entry["webpage_url"], entry["url"]].compactMap { $0 as? String }
                            .compactMap { URL(string: $0) }.first { ["https", "http"].contains($0.scheme) && $0.host != nil }
                        return Job(url: link ?? job.url, destination: destination, quality: job.quality,
                                   readyAt: ready, proxy: job.proxy, cookieBrowser: job.cookieBrowser,
                                   playlistIndex: link == nil ? (entry["playlist_index"] as? Int ?? offset + 1) : nil,
                                   title: entry["title"] as? String ?? "Video " + String(offset + 1))
                    }
                } else {
                    var item = job
                    item.status = "Queued"
                    item.readyAt = ready
                    item.title = info["title"] as? String
                    items = [item]
                }
                DispatchQueue.main.async {
                    guard let index = self.jobs.firstIndex(where: { $0.id == job.id }) else { return }
                    if items.isEmpty {
                        self.jobs[index].status = "Failed"
                        self.jobs[index].detail = "The playlist contains no videos."
                    } else {
                        self.jobs.replaceSubrange(index...index, with: items)
                        self.next()
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.updateJob(job.id) {
                        $0.status = "Failed"
                        $0.detail = "Couldn’t read this link. Check the browser cookies and connection."
                    }
                }
            }
        }
    }

    func clearDownloaded() {
        jobs.removeAll { $0.status == "Downloaded" }
    }

    func updateJob(_ id: UUID, _ edit: (inout Job) -> Void) {
        guard let index = jobs.firstIndex(where: { $0.id == id }) else { return }
        edit(&jobs[index])
    }

    private final class DownloadRun {
        var process: Process?
        var cancelRequested = false
    }
    private var activeDownloads: [UUID: DownloadRun] = [:]

    func cancelDownload(_ id: UUID) {
        guard let run = activeDownloads[id], !run.cancelRequested else { return }
        if let process = run.process, !process.isRunning { return }
        run.cancelRequested = true
        updateJob(id) { $0.status = "Canceling…" }
        guard let process = run.process else { return }
        let pid = process.processIdentifier
        // Signal the private process group when available, including ffmpeg helpers.
        let target = getpgid(pid) == pid ? -pid : pid
        kill(target, SIGINT)
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            guard self.activeDownloads[id] === run, target < 0 || process.isRunning else { return }
            kill(target, SIGTERM)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            guard self.activeDownloads[id] === run, target < 0 || process.isRunning else { return }
            kill(target, SIGKILL)
        }
    }

    private func next() {
        while activeDownloads.count < parallelLimit,
              let index = jobs.firstIndex(where: { $0.status == "Queued" }) {
            let delay = jobs[index].readyAt.timeIntervalSinceNow
            if delay > 0 {
                DispatchQueue.main.asyncAfter(deadline: .now() + delay) { self.next() }
                return
            }
            startDownload(at: index)
        }
    }

    private func startDownload(at index: Int) {
        jobs[index].status = "Downloading"
        let job = jobs[index]
        let run = DownloadRun()
        activeDownloads[job.id] = run
        let destination = job.destination
        DispatchQueue.global(qos: .utility).async {
            let process = Process()
            let pipe = Pipe()
            var failure = ""
            do {
                try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
                var args = ["--no-simulate", "--print", "before_dl:QUEUE_PREVIEW %(thumbnail)s", "--print", "before_dl:QUEUE_TITLE %(title)j", "--progress", "--newline", "--progress-delta", "0.5", "--progress-template", "download:QUEUE_PROGRESS %(progress._percent_str)s|%(progress._speed_str)s|%(progress._eta_str)s", "--print", "post_process:QUEUE_PROCESSING %(id)s","--no-colors","-f",DownloadTool.format,"-S","res:\(job.quality),fps","--throttled-rate","100K","-o","%(clean_stem).185B %(clean_id).48B.%(ext)s"]
                if let index = job.playlistIndex { args += ["--yes-playlist", "--playlist-items", String(index)] }
                else { args.append("--no-playlist") }
                try DownloadTool.configure(process, job: job, args: &args)
                args += ["-P", destination.path] + VideoFilename.metadataArguments
                process.arguments = args + ["--", job.url.absoluteString]
                process.standardOutput = pipe
                process.standardError = pipe
                try DispatchQueue.main.sync {
                    if run.cancelRequested { throw CancellationError() }
                    try process.run()
                    run.process = process
                }
                var tail = Data()
                var pending = Data()
                while true {
                    let chunk = pipe.fileHandleForReading.availableData
                    if chunk.isEmpty { break }
                    pending.append(chunk)
                    while let end = pending.firstIndex(of: 10) {
                        let line = String(decoding: pending[..<end], as: UTF8.self)
                        pending.removeSubrange(...end)
                        if line.hasPrefix("QUEUE_PROGRESS ") {
                            let fields = line.dropFirst("QUEUE_PROGRESS ".count)
                                .components(separatedBy: "|")
                                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            guard fields.count == 3 else { continue }
                            let value = fields[0]
                                .trimmingCharacters(in: CharacterSet(charactersIn: "%"))
                            let progress = Double(value).flatMap { $0.isFinite ? min(100, max(0, $0)) : nil }
                            DispatchQueue.main.async {
                                self.updateJob(job.id) {
                                    guard !run.cancelRequested else { return }
                                    $0.status = "Downloading"
                                    $0.progress = progress
                                    $0.speed = fields[1].first?.isNumber == true ? fields[1] : "—"
                                    $0.eta = fields[2].first?.isNumber == true ? fields[2] : "—"
                                }
                            }
                        } else if line.hasPrefix("QUEUE_PROCESSING ") {
                            DispatchQueue.main.async { if !run.cancelRequested { self.updateJob(job.id) { $0.status = "Processing" } } }
                        }
                        if line.hasPrefix("QUEUE_TITLE "),
                           let title = try? JSONDecoder().decode(String.self, from: Data(line.dropFirst("QUEUE_TITLE ".count).utf8)) {
                            DispatchQueue.main.async { self.updateJob(job.id) { $0.title = title } }
                        }
                        let prefix = "QUEUE_PREVIEW "
                        if line.hasPrefix(prefix), let url = URL(string: String(line.dropFirst(prefix.count))),
                           ["http", "https"].contains(url.scheme?.lowercased() ?? "") {
                            DispatchQueue.main.async { self.updateJob(job.id) { $0.extractedPreview = url } }
                        }
                    }
                    if pending.count > 65536 { pending.removeAll() }
                    tail.append(chunk)
                    tail = Data(tail.suffix(8192))
                }
                process.waitUntilExit()
                if process.terminationStatus != 0 {
                    let lines = String(decoding: tail, as: UTF8.self).split(whereSeparator: { $0.isNewline })
                    failure = (lines.last(where: { $0.contains("ERROR:") }) ?? lines.last).map(String.init) ?? "yt-dlp exited with code \(process.terminationStatus)."
                }
            } catch { failure = error.localizedDescription }
            let result = failure
            DispatchQueue.main.async {
                self.updateJob(job.id) {
                    $0.status = run.cancelRequested ? "Canceled" : (result.isEmpty ? "Downloaded" : "Failed")
                    $0.detail = run.cancelRequested ? "" : result
                }
                self.activeDownloads.removeValue(forKey: job.id)
                self.refresh()
                self.next()
            }
        }
    }
}

struct QueuePreview: View {
    let url: URL?
    let proxy: SOCKSProxy?
    @State private var image: NSImage?

    var body: some View {
        ZStack {
            Color.secondary.opacity(0.1)
            if let image { Image(nsImage: image).resizable().scaledToFit() }
            else { Image(systemName: "film").foregroundStyle(.secondary) }
        }
        .frame(width: 112, height: 66)
        .clipShape(RoundedRectangle(cornerRadius: 4))
        .accessibilityHidden(true)
        .task(id: url) {
            image = nil
            guard let url else { return }
            let config = URLSessionConfiguration.default
            proxy?.apply(to: config)
            let session = URLSession(configuration: config)
            defer { session.finishTasksAndInvalidate() }
            guard let (data, response) = try? await session.data(from: url),
                  let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  !Task.isCancelled else { return }
            image = NSImage(data: data)
        }
    }
}

private struct ProxySettings: View {
    @ObservedObject var library: Library
    @Environment(\.dismiss) var dismiss
    @State private var enabled = false
    @State private var endpoint = ""
    @State private var username = ""
    @State private var password = ""
    @State private var error = ""
    @State private var loaded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("SOCKS5 proxy").font(.title2.bold())
            Toggle("Enable SOCKS5 proxy", isOn: $enabled).toggleStyle(.checkbox)
            Form {
                TextField("Host and port", text: $endpoint, prompt: Text("proxy.example.com:1080"))
                TextField("Username", text: $username, prompt: Text("Optional"))
                SecureField("Password", text: $password)
            }
            if !error.isEmpty { Text(error).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    do {
                        _ = try SOCKSProxy(endpoint: endpoint, username: username, password: password)
                        try ProxyPassword.save(password)
                        library.proxyEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                        library.proxyUsername = username
                        UserDefaults.standard.set(library.proxyEndpoint, forKey: "proxyEndpoint")
                        UserDefaults.standard.set(username, forKey: "proxyUsername")
                        library.proxy = enabled
                        dismiss()
                    } catch { self.error = error.localizedDescription }
                }.keyboardShortcut(.defaultAction).disabled(!loaded)
            }
        }.padding(20).frame(width: 410).onAppear {
            enabled = library.proxy
            endpoint = library.proxyEndpoint
            username = library.proxyUsername
            do { password = try ProxyPassword.read(); loaded = true }
            catch { self.error = error.localizedDescription }
        }
    }
}

struct Content: View {
    @StateObject var library = Library()
    @StateObject private var usb = ExternalBrowser()
    @AppStorage("usbPanelExpanded") private var usbExpanded = false
    @AppStorage("downloadBrowserUsesGallery") private var gallery = false
    @State private var showProxySettings = false
    @State private var confirmingTrash = false
    @State private var trashSelection: [URL] = []
    @State private var naming = false
    @State private var name = ""
    @State private var namingError = ""
    let timer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()
    @State private var externalLibraries: [URL] = []

    private func findExternalLibraries() {
        guard library.files.isEmpty else {
            if !externalLibraries.isEmpty { externalLibraries = [] }
            return
        }
        let matches = ExternalBrowser.mountedDrives().filter { drive in
            let candidate = drive.appendingPathComponent(library.folder.lastPathComponent, isDirectory: true)
            return (try? candidate.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true
        }
        if matches != externalLibraries { externalLibraries = matches }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 18) {
                Text("Video Downloader").font(.title2.weight(.semibold))
                    .frame(minWidth: 180, idealWidth: 305, maxWidth: 330, alignment: .leading)
                Button(action: library.paste) {
                    Label("Paste & Download", systemImage: "arrow.down.to.line")
                }.buttonStyle(.borderedProminent).controlSize(.large).keyboardShortcut("v", modifiers: .command)
                Menu {
                    Picker("Default quality", selection: $library.quality) {
                        ForEach([480,720,1080], id: \.self) { Text("\(String($0))p").tag($0) }
                    }
                    Divider()
                    Picker("Cookies from browser", selection: $library.cookieBrowser) {
                        ForEach(["firefox", "chrome", "safari"], id: \.self) { Text($0.capitalized).tag($0) }
                    }
                    Picker("Parallel downloads", selection: $library.parallelLimit) {
                        ForEach(1...4, id: \.self) { Text(String($0)).tag($0) }
                    }
                    Toggle("Thumbnail gallery", isOn: $gallery)
                    Toggle("Use SOCKS5 proxy", isOn: $library.proxy)
                    Button("SOCKS5 Settings…") { showProxySettings = true }
                } label: {
                    Text("Default: " + String(library.quality) + "p" + (library.proxy ? " · Proxy" : ""))
                }
                .menuStyle(.button).fixedSize().foregroundStyle(.primary)
                .help("Preselect the quality for newly pasted links. Each queued video has its own quality selector.")
                Button("Proxy…") { showProxySettings = true }
                    .fixedSize().help("Configure the SOCKS5 proxy")
                Spacer(minLength: 4)
                        Button(action: library.shareViaAirDrop) {
                            Image(systemName: "dot.radiowaves.left.and.right").accessibilityLabel("AirDrop")
                        }
                        .disabled(library.selectedFiles.isEmpty)
                        .help("Share selected files and folders via AirDrop")
                Button("Bluetooth…", action: library.sendViaBluetooth)
                    .disabled(library.bluetoothFiles.isEmpty)
                    .accessibilityLabel("Send via Bluetooth")
                    .help("Send selected files via Bluetooth File Exchange")
                        Button {
                            trashSelection = library.selectedFiles
                            confirmingTrash = true
                        } label: { Image(systemName: "trash") }
                            .disabled(library.selectedFiles.isEmpty)
                            .help("Move selected items to Trash")
                Button {
                    NSWorkspace.shared.activateFileViewerSelecting(library.selectedFiles.isEmpty ? [library.folder] : library.selectedFiles)
                } label: { Image(systemName: "magnifyingglass") }.help("Reveal in Finder")
            }.padding(.horizontal, 20).padding(.vertical, 10)
            .background(Color(nsColor: .windowBackgroundColor))
            if !library.notice.isEmpty { Text(library.notice).foregroundColor(.secondary).padding(.bottom, 8) }
            Divider()
            HSplitView {
                VStack(alignment: .leading) {
                    HStack {
                        Text("Download Queue (\(library.unfinishedCount))").font(.title2.weight(.semibold))
                        Spacer()
                    }.padding([.horizontal, .top])
                    Divider().padding(.horizontal)
                    if library.jobs.isEmpty { empty("Paste a video link to start downloading.", icon: "arrow.down.to.line") }
                    else {
                        ScrollView {
                            LazyVStack(spacing: 10) { ForEach(library.jobs) { job in
                            HStack(spacing: 10) {
                                QueuePreview(url: job.preview, proxy: job.proxy)
                                VStack(alignment: .leading, spacing: 4) {
                                Text(job.title ?? job.url.absoluteString).font(.headline).lineLimit(2).help(job.url.absoluteString)
                                Text("\(job.status) · \(String(job.quality))p").font(.caption).foregroundColor(.secondary)
                                if job.status == "Queued" {
                                    Picker("Quality", selection: Binding(get: { job.quality }, set: { choice in
                                        library.updateJob(job.id) { $0.quality = choice }
                                    })) {
                                        ForEach([480, 720, 1080], id: \.self) { Text(String($0) + "p").tag($0) }
                                    }.pickerStyle(.segmented).labelsHidden().controlSize(.small).fixedSize()
                                    .accessibilityLabel("Video quality")
                                    TimelineView(.periodic(from: .now, by: 1)) { clock in
                                        let seconds = Int(ceil(job.readyAt.timeIntervalSince(clock.date)))
                                        Text(seconds > 0 ? "Quality review · \(seconds)s" : "Waiting for download")
                                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                    }
                                }
                                if job.status == "Downloading", let percent = job.progress {
                                    HStack {
                                        ProgressView(value: percent, total: 100)
                                        Text(percent / 100, format: .percent.precision(.fractionLength(0)))
                                            .font(.caption.monospacedDigit())
                                    }
                                } else if job.status == "Downloading" || job.status == "Processing" {
                                    ProgressView().progressViewStyle(.linear)
                                }
                                if job.status == "Downloading" {
                                    Text("\(job.speed) · ETA \(job.eta)")
                                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                }
                                if !job.detail.isEmpty { Text(job.detail).font(.caption).foregroundColor(Color(nsColor: .systemRed)).textSelection(.enabled) }
                                }
                                Spacer(minLength: 0)
                                if job.status == "Downloading" || job.status == "Processing" {
                                    Button("Cancel") { library.cancelDownload(job.id) }
                                        .controlSize(.small).help("Cancel this download")
                                }
                            }.padding(.vertical, 12)
                            Divider()
                            } }.padding(.horizontal, 14).padding(.vertical, 6)
                        }
                    }
                    Button(action: library.clearDownloaded) {
                        Text("Clear Downloaded").frame(maxWidth: .infinity)
                    }
                    .controlSize(.large)
                    .padding(14)
                    .disabled(library.jobs.isEmpty)
                    .help("Remove completed entries while other downloads continue")
                }.frame(minWidth: 305, idealWidth: 370, maxWidth: 420, maxHeight: .infinity)
                    .background(Color(nsColor: .textBackgroundColor))
                VStack(alignment: .leading) {
                    HStack(spacing: 10) {
                        Button(action: library.goBack) { Image(systemName: "chevron.left") }
                            .disabled(library.backHistory.isEmpty).help("Back")
                        Button(action: library.goForward) { Image(systemName: "chevron.right") }
                            .disabled(library.forwardHistory.isEmpty).help("Forward")
                        Menu {
                            Button("Choose Folder…", action: library.chooseFolder)
                            Button("Open Parent Folder") { library.navigate(library.folder.deletingLastPathComponent()) }
                        } label: {
                            Label(library.folder.lastPathComponent.isEmpty ? "/" : library.folder.lastPathComponent, systemImage: "folder")
                                .lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
                        }.help(library.folder.path)
                        Button { name = ""; namingError = ""; naming = true } label: { Image(systemName: "folder.badge.plus") }
                            .help("Create subfolder")
                        Button(library.selectedFiles.count == library.files.count && !library.files.isEmpty ? "Deselect All" : "Select All") {
                            library.selectedFiles = library.selectedFiles.count == library.files.count ? [] : library.files
                        }.disabled(library.files.isEmpty)
                    }.padding(.horizontal, 16).padding(.vertical, 12)
                    Divider()
                    if library.files.isEmpty {
                        VStack(spacing: 10) {
                            Text(library.folderError.isEmpty ? "No files in this folder" : "Couldn’t open this folder").font(.headline)
                            Text(library.folderError.isEmpty ? library.folder.path : library.folderError)
                                .foregroundStyle(.secondary).textSelection(.enabled)
                            Button("Choose Folder…", action: library.chooseFolder)
                            ForEach(externalLibraries, id: \.self) { drive in
                                Button("Browse \(library.folder.lastPathComponent) on \(drive.lastPathComponent)") {
                                    usbExpanded = true
                                    usb.refresh()
                                    guard usb.volumes.contains(drive) else { findExternalLibraries(); return }
                                    usb.select(drive)
                                    usb.navigate(drive.appendingPathComponent(library.folder.lastPathComponent, isDirectory: true))
                                }
                            }
                        }.frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                    else if gallery {
                        ScrollView {
                            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 18) {
                                ForEach(library.files, id: \.self) { url in
                                    GalleryItem(library: library, url: url)
                                }
                            }.padding(16)
                        }
                    } else { FileTable(library: library) }
                    if library.folderError.isEmpty {
                        Divider()
                        Text("Videos including subfolders: " + (library.folderVideoBytes.map { ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) } ?? "Calculating…") + (library.sizeIsPartial ? " (partial)" : ""))
                            .font(.caption).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 16).padding(.bottom, 6)
                    }
                }.frame(minWidth: 490, idealWidth: 700, maxWidth: .infinity)
            }
            Divider()
            DisclosureGroup(isExpanded: $usbExpanded) {
                ExternalPanel(browser: usb, library: library)
            } label: {
                Label("USB drives", systemImage: "externaldrive").font(.headline)
            }.padding(.horizontal, 16).padding(.vertical, 8)
            .onChange(of: usbExpanded) { expanded in if expanded { usb.refresh() } }
            .onAppear { if usbExpanded { usb.refresh() } }
            .onReceive(timer) { _ in if usbExpanded { usb.refresh() } }
        }.frame(minWidth: 860, minHeight: 520).onAppear { library.refresh(); findExternalLibraries() }.onReceive(timer) { _ in library.refresh(); findExternalLibraries() }.onChange(of: library.folder) { _ in findExternalLibraries() }
        .alert("Move \(trashSelection.count) selected item(s) to Trash?", isPresented: $confirmingTrash) {
            Button("Cancel", role: .cancel) {}
            Button("Move to Trash", role: .destructive) { library.trash(trashSelection) }
        }
        .sheet(isPresented: $showProxySettings) { ProxySettings(library: library) }
        .sheet(isPresented: $naming) {
            VStack(alignment: .leading) {
                Text("New subfolder").font(.headline)
                TextField("Folder name", text: $name)
                if !namingError.isEmpty { Text(namingError).foregroundColor(Color(nsColor: .systemRed)) }
                HStack {
                    Spacer()
                    Button("Cancel") { naming = false }.keyboardShortcut(.cancelAction)
                    Button("Create") {
                        do { try library.createFolder(name); naming = false }
                        catch { namingError = error.localizedDescription }
                    }.keyboardShortcut(.defaultAction)
                }
            }.padding().frame(width: 340)
        }
    }
    func empty(_ message: String, icon: String) -> some View {
        VStack(spacing: 14) {
            Image(systemName: icon).font(.system(size: 32, weight: .light))
                .foregroundStyle(.secondary)
                .frame(width: 72, height: 72)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 20))
            Text(message).font(.callout).foregroundColor(.secondary).multilineTextAlignment(.center)
        }.padding().frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

@main struct Downloader: App {
    var body: some Scene {
        Window("Video Downloader", id: "main") { Content() }.defaultSize(width: 1180, height: 720)
    }
}

final class DownloadTable: NSTableView {
    override func mouseDown(with event: NSEvent) {
        let point = convert(event.locationInWindow, from: nil)
        let index = row(at: point)
        if column(at: point) == 0, index >= 0 {
            if selectedRowIndexes.contains(index) { deselectRow(index) }
            else { selectRowIndexes(IndexSet(integer: index), byExtendingSelection: true) }
            return
        }
        super.mouseDown(with: event)
    }
}

final class FinderButton: NSButton {
    var file: URL?
    @objc func reveal() {
        if let file { NSWorkspace.shared.activateFileViewerSelecting([file]) }
    }
}

struct FileTable: NSViewRepresentable {
    let library: any FileListing
    let files: [URL]
    let details: [URL: FileDetails]
    let selection: Set<URL>
    let marks: [String: HealthMark]
    let repairEnabled: Bool

    init(library: any FileListing) {
        self.library = library
        files = library.files
        details = library.details
        selection = Set(library.selectedFiles)
        marks = (library as? ExternalBrowser)?.marks ?? [:]
        repairEnabled = (library as? ExternalBrowser)?.busy == false
    }

    func makeCoordinator() -> Coordinator { Coordinator(library) }

    func makeNSView(context: Context) -> NSScrollView {
        let table = DownloadTable()
        let checks = NSTableColumn(identifier: .init("check"))
        checks.minWidth = 26
        checks.maxWidth = 26
        checks.width = 26
        checks.resizingMask = []
        table.addTableColumn(checks)
        let column = NSTableColumn(identifier: .init("name"))
        column.sortDescriptorPrototype = NSSortDescriptor(key: "name", ascending: true)
        column.title = "Name"
        column.width = 300
        column.minWidth = 150
        checks.title = ""
        table.addTableColumn(column)
        for (id, title, width) in [("size", "Size", 85), ("modified", "Date Modified", 165)] {
            let field = NSTableColumn(identifier: .init(id))
            field.sortDescriptorPrototype = NSSortDescriptor(key: id, ascending: false)
            field.title = title
            field.width = CGFloat(width)
            field.minWidth = CGFloat(width - 15)
            field.resizingMask = .userResizingMask
            table.addTableColumn(field)
        }
        table.allowsColumnReordering = false
        table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        table.allowsMultipleSelection = true
        table.backgroundColor = .textBackgroundColor
        table.gridStyleMask = [.solidHorizontalGridLineMask]
        table.gridColor = .separatorColor
        table.rowHeight = 42
        table.style = .fullWidth
        table.intercellSpacing = NSSize(width: 4, height: 3)
        table.sortDescriptors = [NSSortDescriptor(key: library.sortKey, ascending: library.ascending)]
        table.dataSource = context.coordinator
        table.delegate = context.coordinator
        table.target = context.coordinator
        table.doubleAction = #selector(Coordinator.openRow(_:))
        table.registerForDraggedTypes([.fileURL])
        table.setDraggingSourceOperationMask(.move, forLocal: true)
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.documentView = table
        table.autoresizingMask = [.width]
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let table = scroll.documentView as? NSTableView else { return }
        let model = context.coordinator
        model.syncing = true
        defer { model.syncing = false }
        if model.rows != files || model.details != details || model.marks != marks || model.repairEnabled != repairEnabled {
            model.marks = marks
            model.repairEnabled = repairEnabled
            model.details = details
            model.rows = files
            table.reloadData()
        }
        let indexes = IndexSet(model.rows.indices.filter { selection.contains(model.rows[$0]) })
        if indexes != table.selectedRowIndexes { table.selectRowIndexes(indexes, byExtendingSelection: false) }
        model.updateChecks(table)
    }

    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        let library: any FileListing
        var syncing = false
        let previews = NSCache<NSString, NSImage>()
        var details: [URL: FileDetails] = [:]
        var marks: [String: HealthMark] = [:]
        var repairEnabled = false
        var rows: [URL] = []
        init(_ library: any FileListing) { self.library = library; previews.countLimit = 256 }
        func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
            guard let descriptor = tableView.sortDescriptors.first, let key = descriptor.key else { return }
            library.sortFiles(by: key, ascending: descriptor.ascending)
        }

        func numberOfRows(in tableView: NSTableView) -> Int { rows.count }
        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            let file = rows[row]
            if tableColumn?.identifier.rawValue == "check" {
                let box = NSButton(checkboxWithTitle: "", target: self, action: #selector(toggleRow(_:)))
                box.setAccessibilityLabel("Select " + file.lastPathComponent)
                box.state = tableView.selectedRowIndexes.contains(row) ? .on : .off
                return box
            }
            if let id = tableColumn?.identifier.rawValue, ["size", "modified"].contains(id) {
                let detail = details[file]
                let value = id == "size"
                    ? detail?.size.map { ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .file) }
                    : detail?.modified?.formatted(date: .abbreviated, time: .shortened)
                let label = NSTextField(labelWithString: value ?? "—")
                label.lineBreakMode = .byTruncatingTail
                let cell = NSStackView(views: [label])
                cell.toolTip = value
                return cell
            }
            let icon = NSImageView(image: NSWorkspace.shared.icon(forFile: file.path))
            icon.widthAnchor.constraint(equalToConstant: 52).isActive = true
            icon.heightAnchor.constraint(equalToConstant: 32).isActive = true
            icon.imageScaling = .scaleProportionallyUpOrDown
            if !file.hasDirectoryPath, UTType(filenameExtension: file.pathExtension)?.conforms(to: .movie) == true {
                let stamp = (try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)?.timeIntervalSince1970 ?? 0
                let key = (file.path + String(stamp)) as NSString
                if let cached = previews.object(forKey: key) { icon.image = cached }
                else {
                    let request = QLThumbnailGenerator.Request(fileAt: file, size: CGSize(width: 88, height: 52), scale: 2, representationTypes: .thumbnail)
                    QLThumbnailGenerator.shared.generateBestRepresentation(for: request) { [weak self, weak icon] result, _ in
                        guard let result else { return }
                        DispatchQueue.main.async {
                            let image = result.nsImage
                            self?.previews.setObject(image, forKey: key)
                            icon?.image = image
                        }
                    }
                }
            }
            let label = NSTextField(labelWithString: file.lastPathComponent)
            label.lineBreakMode = .byTruncatingMiddle
            let reveal = FinderButton()
            reveal.file = file
            reveal.target = reveal
            reveal.action = #selector(FinderButton.reveal)
            reveal.image = NSImage(systemSymbolName: "magnifyingglass", accessibilityDescription: "Reveal in Finder")
            reveal.imagePosition = .imageOnly
            reveal.isBordered = false
            reveal.toolTip = "Reveal in Finder"
            reveal.setAccessibilityLabel("Reveal " + file.lastPathComponent + " in Finder")
            label.setContentHuggingPriority(.defaultLow, for: .horizontal)
            label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            reveal.widthAnchor.constraint(equalToConstant: 26).isActive = true
            label.font = .systemFont(ofSize: 13, weight: .medium)
            var views: [NSView] = [icon, label]
            if let browser = library as? ExternalBrowser, let mark = marks[file.resolvingSymlinksInPath().standardizedFileURL.path], mark.details == details[file] {
                let badge = NSImageView()
                badge.image = NSImage(systemSymbolName: mark.damaged ? "exclamationmark.triangle.fill" : "checkmark.circle.fill", accessibilityDescription: mark.damaged ? "Verification failed" : "Verified")
                badge.contentTintColor = mark.damaged ? .systemOrange : .systemGreen
                badge.toolTip = mark.damaged ? "Verification failed" : "Passed video check"
                views.append(badge)
                if mark.damaged {
                    let fix = RepairButton()
                    fix.title = "Fix…"
                    fix.bezelStyle = .rounded
                    fix.isEnabled = repairEnabled
                    fix.target = fix
                    fix.action = #selector(RepairButton.performRepair)
                    fix.toolTip = "Create a verified recovery copy"
                    fix.repair = { [weak browser] in browser?.repairVideo(file) }
                    views.append(fix)
                }
            }
            views.append(reveal)
            let view = NSStackView(views: views)
            view.spacing = 10
            view.distribution = .fill
            view.toolTip = file.lastPathComponent
            return view
        }

        @objc func toggleRow(_ box: NSButton) {
            var parent = box.superview
            while let view = parent {
                if let table = view as? NSTableView {
                    let row = table.row(for: box)
                    guard row >= 0 else { return }
                    if box.state == .on { table.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: true) }
                    else { table.deselectRow(row) }
                    return
                }
                parent = view.superview
            }
        }

        func updateChecks(_ table: NSTableView) {
            let range = table.rows(in: table.visibleRect)
            guard range.length > 0 else { return }
            for row in range.location..<NSMaxRange(range) {
                (table.view(atColumn: 0, row: row, makeIfNecessary: false) as? NSButton)?.state = table.selectedRowIndexes.contains(row) ? .on : .off
            }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !syncing, let table = notification.object as? NSTableView else { return }
            let files = table.selectedRowIndexes.compactMap { rows.indices.contains($0) ? rows[$0] : nil }
            if files != library.selectedFiles { library.selectedFiles = files }
        }

        @objc func openRow(_ table: NSTableView) {
            guard rows.indices.contains(table.clickedRow) else { return }
            let url = rows[table.clickedRow]
            if url.hasDirectoryPath { library.navigate(url) }
            else { NSWorkspace.shared.activateFileViewerSelecting([url]) }
        }

        func tableView(_ tableView: NSTableView, pasteboardWriterForRow row: Int) -> NSPasteboardWriting? {
            rows[row].hasDirectoryPath ? nil : rows[row] as NSURL
        }

        func tableView(_ tableView: NSTableView, validateDrop info: NSDraggingInfo, proposedRow row: Int, proposedDropOperation operation: NSTableView.DropOperation) -> NSDragOperation {
            guard info.draggingSource as? NSTableView === tableView, operation == .on,
                  rows.indices.contains(row), rows[row].hasDirectoryPath else { return [] }
            return .move
        }

        func tableView(_ tableView: NSTableView, acceptDrop info: NSDraggingInfo, row: Int, dropOperation: NSTableView.DropOperation) -> Bool {
            guard self.tableView(tableView, validateDrop: info, proposedRow: row, proposedDropOperation: dropOperation) == .move,
                  let sources = info.draggingPasteboard.readObjects(forClasses: [NSURL.self]) as? [URL],
                  !sources.isEmpty, sources.allSatisfy({ rows.contains($0) && !$0.hasDirectoryPath }) else { return false }
            library.moveFiles(sources, into: rows[row])
            return true
        }
    }
}

private struct GalleryItem: View {
    @ObservedObject var library: Library
    let url: URL
    @State private var preview: NSImage?
    @State private var targeted = false

    private var selected: Binding<Bool> {
        Binding(get: { library.selectedFiles.contains(url) }, set: { checked in
            library.selectedFiles.removeAll { $0 == url }
            if checked { library.selectedFiles.append(url) }
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            ZStack {
                RoundedRectangle(cornerRadius: 8).fill(.quaternary)
                if let preview {
                    GeometryReader { geometry in
                        Image(nsImage: preview).resizable().scaledToFill()
                            .frame(width: geometry.size.width, height: geometry.size.height).clipped()
                    }
                } else {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                        .resizable().scaledToFit().frame(width: 64, height: 64)
                }
            }
            .aspectRatio(16/9, contentMode: .fit)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(selected.wrappedValue || targeted ? Color.accentColor : .clear, lineWidth: 3))
            .onTapGesture(count: 2) {
                if url.hasDirectoryPath { library.navigate(url) }
                else { NSWorkspace.shared.activateFileViewerSelecting([url]) }
            }
            .onTapGesture { selected.wrappedValue.toggle() }
            .overlay(alignment: .topLeading) {
                Toggle("Select " + url.lastPathComponent, isOn: selected).labelsHidden().toggleStyle(.checkbox)
                    .padding(4).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 4)).padding(6)
            }
            HStack {
                Text(url.lastPathComponent).font(.headline).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 2)
                Button { NSWorkspace.shared.activateFileViewerSelecting([url]) } label: {
                    Image(systemName: "magnifyingglass")
                }.help("Reveal in Finder").accessibilityLabel("Reveal in Finder")
            }
            Text(library.details[url]?.summary ?? "").font(.caption).foregroundStyle(.secondary).lineLimit(2)
        }
        .onDrag { NSItemProvider(object: url as NSURL) }
        .onDrop(of: [.fileURL], isTargeted: $targeted) { providers in
            guard url.hasDirectoryPath, let provider = providers.first else { return false }
            let folder = library.folder
            let selection = library.selectedFiles
            provider.loadObject(ofClass: NSURL.self) { object, _ in
                guard let source = object as? URL else { return }
                DispatchQueue.main.async {
                    guard library.folder == folder, library.files.contains(source), !source.hasDirectoryPath else { return }
                    let files = selection.contains(source) ? selection.filter { !$0.hasDirectoryPath && library.files.contains($0) } : [source]
                    library.moveFiles(files, into: url)
                }
            }
            return true
        }
        .task(id: library.details[url]?.modified) {
            preview = nil
            guard !url.hasDirectoryPath, UTType(filenameExtension: url.pathExtension)?.conforms(to: .movie) == true else { return }
            let request = QLThumbnailGenerator.Request(fileAt: url, size: CGSize(width: 480, height: 270), scale: 1.5, representationTypes: .thumbnail)
            let result = try? await QLThumbnailGenerator.shared.generateBestRepresentation(for: request)
            if !Task.isCancelled { preview = result?.nsImage }
        }
    }
}

final class CheckSession {
    private let lock = NSLock()
    private var stopped = false
    private var processes: [Process] = []
    func check() throws {
        lock.lock(); defer { lock.unlock() }
        if stopped { throw CancellationError() }
    }
    func start(_ process: Process) throws {
        lock.lock(); defer { lock.unlock() }
        if stopped { throw CancellationError() }
        try process.run()
        processes.append(process)
    }
    func finished(_ process: Process) {
        lock.lock(); defer { lock.unlock() }
        processes.removeAll { $0 === process }
    }
    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopped = true
        for process in processes where process.isRunning { process.terminate() }
    }
}

struct HealthMark: Equatable {
    let details: FileDetails
    let damaged: Bool
}

final class RepairButton: NSButton {
    var repair: (() -> Void)?
    @objc func performRepair() { repair?() }
}

enum VideoHealth {
    static func isVideo(_ file: URL) -> Bool {
        let ext = file.pathExtension.lowercased()
        return ["mp4","m4v","mov","webm","mkv","avi","flv","ts","mts","m2ts","mpeg","mpg","ogv","3gp","wmv","vob"].contains(ext)
            || UTType(filenameExtension: ext)?.conforms(to: .movie) == true
    }

    struct Result {
        let code: Int32
        let diagnostic: String
    }

    static func executable() throws -> String {
        let candidates = ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", NSHomeDirectory() + "/Downloads/Downloader/ffmpeg"]
        guard let binary = candidates.first(where: FileManager.default.isExecutableFile(atPath:)) else { throw failure("FFmpeg is unavailable.") }
        return binary
    }

    static func duration(_ file: URL, session: CheckSession?) throws -> Double? {
        let probe = URL(fileURLWithPath: try executable()).deletingLastPathComponent().appendingPathComponent("ffprobe")
        guard FileManager.default.isExecutableFile(atPath: probe.path) else { return nil }
        let process = Process()
        process.executableURL = probe
        process.arguments = ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", file.path]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        if let session { try session.start(process) } else { try process.run() }
        defer { session?.finished(process) }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        try session?.check()
        guard let seconds = Double(String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)), seconds.isFinite, seconds > 0 else { return nil }
        return seconds
    }

    static func run(_ arguments: [String], session: CheckSession? = nil, timestamp: ((Double) -> Void)? = nil) throws -> Result {
        let binary = try executable()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binary)
        process.arguments = ["-nostdin", "-hide_banner", "-v", "error"] + (timestamp == nil ? [] : ["-progress", "pipe:1", "-nostats"]) + arguments
        let pipe = Pipe()
        let timing = Pipe()
        if timestamp != nil { process.standardOutput = timing } else { process.standardOutput = FileHandle.nullDevice }
        process.standardError = pipe
        if let session { try session.start(process) } else { try process.run() }
        defer { session?.finished(process) }
        let reader = DispatchGroup()
        if let timestamp {
            DispatchQueue.global(qos: .utility).async(group: reader) {
                var pending = Data()
                while true {
                    let chunk = timing.fileHandleForReading.availableData
                    if chunk.isEmpty { break }
                    pending.append(chunk)
                    while let end = pending.firstIndex(of: 10) {
                        let line = String(decoding: pending[..<end], as: UTF8.self)
                        pending.removeSubrange(...end)
                        if line.hasPrefix("out_time_us="), let us = Double(line.dropFirst(12)), us.isFinite {
                            timestamp(us / 1_000_000)
                        }
                    }
                }
            }
        }
        var log = Data()
        while true {
            let chunk = pipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            log.append(chunk.prefix(max(0, 2048 - log.count)))
        }
        process.waitUntilExit()
        reader.wait()
        try session?.check()
        return Result(code: process.terminationStatus, diagnostic: String(decoding: log, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static func failure(_ text: String) -> NSError {
        NSError(domain: "VideoHealth", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }

    static func decodeError(_ file: URL, session: CheckSession? = nil, fraction: ((Double) -> Void)? = nil) throws -> String? {
        var timestamp: ((Double) -> Void)?
        if let fraction, let seconds = try duration(file, session: session) {
            timestamp = { fraction(min(0.999, max(0, $0 / seconds))) }
            fraction(0)
        }
        let result = try run(["-xerror", "-err_detect", "explode", "-abort_on", "empty_output_stream", "-threads", "2", "-i", file.path,
                              "-map", "0:V", "-map", "0:a?", "-f", "null", "-"], session: session, timestamp: timestamp)
        if result.code == 0 && result.diagnostic.isEmpty { return nil }
        return result.diagnostic.isEmpty ? "FFmpeg exit code " + String(result.code) : result.diagnostic
    }

    static func repair(_ source: URL, session: CheckSession? = nil,
                       progress: @escaping (String, Double?) -> Void = { _, _ in }) throws -> URL {
        let seconds = try duration(source, session: session)
        let fm = FileManager.default
        let parent = source.deletingLastPathComponent()
        let stem = String(decoding: source.deletingPathExtension().lastPathComponent.utf8.prefix(222), as: UTF8.self)
        var lastError = ""
        for codecs in [["-c", "copy"], ["-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-c:a", "aac"]] {
            let stage = parent.appendingPathComponent(".repair-" + UUID().uuidString + ".mkv")
            defer { try? fm.removeItem(at: stage) }
            try session?.check()
            let phase = codecs == ["-c", "copy"] ? "Recovering" : "Re-encoding"
            progress(phase, seconds == nil ? nil : 0)
            let result = try run(["-n", "-fflags", "+discardcorrupt+genpts", "-err_detect", "ignore_err", "-i", source.path,
                                  "-map", "0:V", "-map", "0:a?"] + codecs + [stage.path], session: session) { time in
                if let seconds { progress(phase, min(0.999, max(0, time / seconds))) }
            }
            guard result.code == 0 else { lastError = result.diagnostic; continue }
            progress("Verifying recovery", nil)
            if let error = try decodeError(stage, session: session, fraction: { progress("Verifying recovery", $0) }) {
                lastError = error
                continue
            }
            try session?.check()
            var number = 1
            while true {
                let suffix = number == 1 ? "" : " " + String(number)
                let target = parent.appendingPathComponent(stem + " - recovered" + suffix + ".mkv")
                do { try fm.moveItem(at: stage, to: target); return target }
                catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileWriteFileExistsError { number += 1 }
            }
        }
        throw failure(lastError.isEmpty ? "No decodable video could be recovered." : lastError)
    }
}

enum VerifiedFinderMove {
    static func checksum(_ url: URL, session: CheckSession? = nil, fraction: ((Double) -> Void)? = nil) throws -> String {
        let fm = FileManager.default
        let before = try fm.attributesOfItem(atPath: url.path)
        guard before[.type] as? FileAttributeType == .typeRegular else { throw CocoaError(.fileReadUnsupportedScheme) }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        var hash = SHA256()
        var bytes = 0
        var lastUpdate = -Double.infinity
        let size = (before[.size] as? NSNumber)?.doubleValue ?? 0
        while let chunk = try file.read(upToCount: 1024 * 1024), !chunk.isEmpty {
            try session?.check()
            hash.update(data: chunk)
            bytes += chunk.count
            let now = ProcessInfo.processInfo.systemUptime
            if size > 0 && now - lastUpdate >= 0.2 { fraction?(min(1, Double(bytes) / size)); lastUpdate = now }
        }
        let after = try fm.attributesOfItem(atPath: url.path)
        guard [FileAttributeKey.size, .modificationDate, .systemFileNumber, .systemNumber].allSatisfy({
            (after[$0] as? NSObject)?.isEqual(before[$0]) == true
        }) else { throw NSError(domain: "Downloader", code: 5, userInfo: [NSLocalizedDescriptionKey: url.lastPathComponent + " changed during checksum verification."]) }
        fraction?(1)
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static func matches(_ source: URL, _ target: URL, session: CheckSession? = nil) throws -> Bool {
        let fm = FileManager.default
        let lhs = try fm.attributesOfItem(atPath: source.path)
        let rhs = try fm.attributesOfItem(atPath: target.path)
        guard let kind = lhs[.type] as? FileAttributeType, kind == rhs[.type] as? FileAttributeType else { return false }
        switch kind {
        case .typeDirectory:
            for name in try fm.contentsOfDirectory(atPath: source.path) {
                guard try matches(source.appendingPathComponent(name), target.appendingPathComponent(name), session: session) else { return false }
            }
            return true
        case .typeSymbolicLink:
            return try fm.destinationOfSymbolicLink(atPath: source.path) == fm.destinationOfSymbolicLink(atPath: target.path)
        case .typeRegular:
            guard lhs[.size] as? NSNumber == rhs[.size] as? NSNumber else { return false }
            let a = try FileHandle(forReadingFrom: source)
            defer { try? a.close() }
            let b = try FileHandle(forReadingFrom: target)
            defer { try? b.close() }
            while true {
                try session?.check()
                let left = try a.read(upToCount: 1024 * 1024)
                let right = try b.read(upToCount: 1024 * 1024)
                guard left == right else { return false }
                if left?.isEmpty != false { break }
            }
            let current = try fm.attributesOfItem(atPath: source.path)
            return [.size, .modificationDate, .systemFileNumber].allSatisfy { (current[$0] as? NSObject)?.isEqual(lhs[$0]) == true }
        default: return false
        }
    }

    static func verify(_ source: URL, _ target: URL, session: CheckSession? = nil, mark: (URL, Bool) -> Void = { _, _ in }, fraction: ((Double) -> Void)? = nil, progress: (String) -> Void) throws -> [String] {
        let fm = FileManager.default
        try session?.check()
        let type = try fm.attributesOfItem(atPath: source.path)[.type] as? FileAttributeType
        if type == .typeDirectory {
            guard try fm.attributesOfItem(atPath: target.path)[.type] as? FileAttributeType == .typeDirectory else {
                return [target.path + " — folder type differs"]
            }
            var issues: [String] = []
            for name in try fm.contentsOfDirectory(atPath: source.path) {
                let child = target.appendingPathComponent(name)
                do { issues += try verify(source.appendingPathComponent(name), child, session: session, mark: mark, fraction: fraction, progress: progress) }
                catch is CancellationError { throw CancellationError() }
                catch { issues.append(child.path + " — verification incomplete: " + error.localizedDescription) }
            }
            return issues
        }
        if type == .typeRegular {
            progress("Checking SHA-256 · " + target.lastPathComponent)
            let original = try checksum(source, session: session) { fraction?($0 / 2) }
            let copy = try checksum(target, session: session) { fraction?(0.5 + $0 / 2) }
            guard original == copy else {
                if VideoHealth.isVideo(target) { mark(target, true) }
                return [target.path + " — SHA-256 checksums differ.\nOriginal: " + original + "\nUSB: " + copy]
            }
        } else if try !matches(source, target) {
            return [target.path + " — USB contents differ from the original."]
        }
        guard type == .typeRegular && VideoHealth.isVideo(source) else { return [] }
        progress("Checking video and audio in " + target.lastPathComponent)
        if try VideoHealth.decodeError(target, session: session, fraction: fraction) != nil {
            mark(target, true)
            return [target.path + " — bytes match, but FFmpeg could not decode cleanly. " + "video marked for repair."]
        }
        mark(target, false)
        return []
    }

    static func validate(_ source: URL, destination: URL) throws {
        let original = source.resolvingSymlinksInPath().standardizedFileURL.path
        let target = destination.appendingPathComponent(source.lastPathComponent).resolvingSymlinksInPath().standardizedFileURL.path
        guard original != target, !target.hasPrefix(original + "/"), !original.hasPrefix(target + "/") else {
            throw NSError(domain: "Downloader", code: 4, userInfo: [NSLocalizedDescriptionKey: "Choose a separate destination for " + source.lastPathComponent + "."])
        }
    }
}

final class ExternalBrowser: ObservableObject, FileListing {
    @Published var volumes: [URL] = []
    @Published var root: URL?
    @Published var folder: URL?
    @Published var files: [URL] = []
    @Published var details: [URL: FileDetails] = [:]
    @Published var selectedFiles: [URL] = []
    var sortKey = "name"
    var ascending = true

    func sortFiles(by key: String, ascending: Bool) {
        sortKey = key
        self.ascending = ascending
        files = ordered(files)
    }

    @Published var status = ""
    @Published var listingError = ""
    @Published var busy = false

    static func mountedDrives() -> [URL] {
        let keys: Set<URLResourceKey> = [.volumeIsInternalKey, .volumeIsLocalKey, .volumeIsRemovableKey]
        let mounted = FileManager.default.mountedVolumeURLs(includingResourceValuesForKeys: Array(keys), options: [.skipHiddenVolumes]) ?? []
        let directory = URL(fileURLWithPath: "/Volumes", isDirectory: true)
        let candidates = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles])) ?? []
        let roots = Set((mounted + candidates).map { $0.standardizedFileURL })
        return roots.filter { url in
            guard url.path.hasPrefix("/Volumes/"), let values = try? url.resourceValues(forKeys: keys) else { return false }
            return values.volumeIsLocal == true && (values.volumeIsInternal == false || values.volumeIsRemovable == true)
        }.sorted { $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending }
    }

    func refresh() {
        volumes = Self.mountedDrives()
        if root.map({ volumes.contains($0) }) != true {
            root = volumes.first
            folder = root
        }
        list()
    }

    func list() {
        listingError = ""
        do {
            let entries = try folder.map {
                try FileManager.default.contentsOfDirectory(at: $0, includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey, .contentModificationDateKey], options: [.skipsHiddenFiles])
            } ?? []
            details = Dictionary(uniqueKeysWithValues: entries.map { ($0, FileDetails($0)) })
            files = ordered(entries)
            selectedFiles = selectedFiles.filter { files.contains($0) }
        } catch {
            files = []
            details = [:]
            selectedFiles = []
            listingError = error.localizedDescription
        }
    }

    private func checkedFolder(_ expected: URL?) throws -> URL {
        guard let folder, folder == expected, let root, volumes.contains(root),
              FileManager.default.fileExists(atPath: folder.path) else { throw CocoaError(.fileNoSuchFile) }
        let base = root.resolvingSymlinksInPath().standardizedFileURL.path
        let actual = folder.resolvingSymlinksInPath().standardizedFileURL.path
        guard actual == base || actual.hasPrefix(base + "/") else { throw CocoaError(.fileWriteNoPermission) }
        return folder
    }

    func createFolder(_ name: String, in expected: URL?) throws {
        let destination = try checkedFolder(expected)
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !name.contains("/"), ![".", ".."].contains(name) else {
            throw NSError(domain: "Downloader", code: 2, userInfo: [NSLocalizedDescriptionKey: "Enter a folder name without a slash."])
        }
        try FileManager.default.createDirectory(at: destination.appendingPathComponent(name), withIntermediateDirectories: false)
        list()
    }

    func trash(_ selection: [URL], in expected: URL?) {
        var failed = false
        do {
            _ = try checkedFolder(expected)
            for url in selection where files.contains(url) {
                do { try FileManager.default.trashItem(at: url, resultingItemURL: nil) }
                catch { failed = true }
            }
        } catch { failed = true }
        status = failed ? "Some items could not be moved to Trash." : ""
        list()
    }

    func moveFiles(_ sources: [URL], into target: URL) {
        var failed = false
        do {
            _ = try checkedFolder(folder)
            guard files.contains(target), target.hasDirectoryPath,
                  target.resolvingSymlinksInPath().deletingLastPathComponent().standardizedFileURL.path == folder?.resolvingSymlinksInPath().standardizedFileURL.path else { return }
            for source in sources where files.contains(source) && !source.hasDirectoryPath {
                do { try FileManager.default.moveItem(at: source, to: target.appendingPathComponent(source.lastPathComponent)) }
                catch { failed = true }
            }
        } catch { failed = true }
        status = failed ? "Some items could not be moved." : ""
        list()
    }

    func select(_ volume: URL) {
        root = volume
        folder = volume
        list()
    }

    func navigate(_ directory: URL) {
        guard let root else { return }
        let path = directory.resolvingSymlinksInPath().standardizedFileURL.path
        let base = root.resolvingSymlinksInPath().standardizedFileURL.path
        guard path == base || path.hasPrefix(base + "/") else { return }
        folder = directory
        list()
    }

    @Published var marks: [String: HealthMark] = [:]
    @Published var checkFraction: Double?
    @Published var checking: CheckSession?

    private func mark(_ file: URL, _ damaged: Bool) {
        let value = HealthMark(details: FileDetails(file), damaged: damaged)
        DispatchQueue.main.async { self.marks[file.resolvingSymlinksInPath().standardizedFileURL.path] = value }
    }

    @Published private(set) var recovering = false

    var selectedRecoveryVideos: [URL] {
        selectedFiles.filter { !$0.hasDirectoryPath && VideoHealth.isVideo($0) }
    }

    func repairVideo(_ file: URL) {
        recoverVideos([file])
    }

    func recoverVideos(_ selection: [URL]) {
        guard !busy else { return }
        do { _ = try checkedFolder(folder) } catch { status = "Choose an available USB folder."; return }
        let videos = selection.filter { files.contains($0) && !$0.hasDirectoryPath && VideoHealth.isVideo($0) }
        guard !videos.isEmpty else { return }
        let flagged = Set(videos.filter {
            let mark = marks[$0.resolvingSymlinksInPath().standardizedFileURL.path]
            return mark?.damaged == true && mark?.details == details[$0]
        })
        let session = CheckSession()
        busy = true
        recovering = true
        checking = session
        checkFraction = nil
        status = "Preparing recovery…"
        DispatchQueue.global(qos: .utility).async {
            var recovered = 0, healthy = 0, failed = 0
            for (index, file) in videos.enumerated() {
                let show: (String, Double?) -> Void = { phase, fraction in
                    DispatchQueue.main.async {
                        guard self.checking === session else { return }
                        self.status = "\(phase) · \(index + 1) of \(videos.count) · " + file.lastPathComponent
                        self.checkFraction = fraction
                    }
                }
                do {
                    try session.check()
                    if !flagged.contains(file) {
                        show("Checking original", nil)
                        if try VideoHealth.decodeError(file, session: session, fraction: { show("Checking original", $0) }) == nil {
                            self.mark(file, false)
                            healthy += 1
                            continue
                        }
                        self.mark(file, true)
                    }
                    let copy = try VideoHealth.repair(file, session: session, progress: show)
                    self.mark(copy, false)
                    recovered += 1
                } catch is CancellationError { break }
                catch { failed += 1 }
            }
            let stopped = (try? session.check()) == nil
            let message = (stopped ? "Recovery stopped" : "Recovery finished") + " · \(recovered) recovered · \(healthy) healthy · \(failed) failed"
            DispatchQueue.main.async {
                self.status = message
                self.checking = nil
                self.recovering = false
                self.busy = false
                self.refresh()
            }
        }
    }

    func checkSelectedVideos() {
        guard !busy, !selectedFiles.isEmpty else { return }
        do { _ = try checkedFolder(folder) } catch { status = "Choose an available USB folder."; return }
        let selection = selectedFiles.filter { files.contains($0) }
        let session = CheckSession()
        checking = session
        checkFraction = nil
        busy = true
        status = "Checking selected videos…"
        DispatchQueue.global(qos: .utility).async {
            let workers = OperationQueue()
            workers.maxConcurrentOperationCount = 2
            workers.qualityOfService = .utility
            let fm = FileManager.default
            let lock = NSLock()
            var passed = 0, damaged = 0, unavailable = 0
            var videos: [URL] = []
            func collect(_ url: URL) throws {
                try session.check()
                let type = try fm.attributesOfItem(atPath: url.path)[.type] as? FileAttributeType
                if type == .typeDirectory {
                    for child in try fm.contentsOfDirectory(at: url, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) { try collect(child) }
                } else if type == .typeRegular && VideoHealth.isVideo(url) {
                    videos.append(url)
                }
            }
            for item in selection {
                do { try collect(item) } catch is CancellationError { break } catch { lock.lock(); unavailable += 1; lock.unlock() }
            }
            var fractions = Array(repeating: 0.0, count: videos.count)
            var completedUnits = 0.0
            func publish(_ index: Int, _ value: Double) {
                lock.lock()
                defer { lock.unlock() }
                let delta = max(0, value - fractions[index])
                fractions[index] += delta
                completedUnits += delta
                let aggregate = completedUnits / Double(fractions.count)
                DispatchQueue.main.async { if self.checking === session { self.checkFraction = aggregate } }
            }
            for (index, url) in videos.enumerated() {
                    workers.addOperation {
                        do {
                            let failed = try VideoHealth.decodeError(url, session: session, fraction: { value in
                                publish(index, value)
                            }) != nil
                            publish(index, 1)
                            self.mark(url, failed)
                            lock.lock()
                            if failed { damaged += 1 } else { passed += 1 }
                            lock.unlock()
                        } catch is CancellationError {} catch {
                            publish(index, 1); lock.lock(); unavailable += 1; lock.unlock()
                        }
                    }
            }
            workers.waitUntilAllOperationsAreFinished()
            let stopped = (try? session.check()) == nil
            let message = (stopped ? "Check stopped" : "Check finished") + " · \(passed) passed · \(damaged) flagged · \(unavailable) unavailable"
            DispatchQueue.main.async { self.status = message; self.busy = false; self.checking = nil; self.refresh() }
        }
    }

    func transfer(_ files: [URL], move: Bool, library: Library) {
        guard !busy, !files.isEmpty else { return }
        guard let destination = folder, let root, volumes.contains(root),
              FileManager.default.fileExists(atPath: destination.path) else {
            status = "Reconnect the drive and choose a destination folder."
            refresh()
            return
        }
        guard let script = Bundle.main.url(forResource: "TransferWithFinder", withExtension: "applescript") else {
            status = "The Finder transfer script is missing."
            return
        }
        let session = CheckSession()
        busy = true
        status = (move ? "Moving in Finder to " : "Copying in Finder to ") + destination.path
        DispatchQueue.global(qos: .userInitiated).async {
            let fm = FileManager.default
            var verified = 0
            var stopReason: String?
            for source in files {
                do {
                    DispatchQueue.main.async { self.checkFraction = nil }
                    try session.check()
                    try VerifiedFinderMove.validate(source, destination: destination)
                    var target = destination.appendingPathComponent(source.lastPathComponent)
                    if !move || !fm.fileExists(atPath: target.path) {
                        DispatchQueue.main.async { self.status = "Copying " + source.lastPathComponent + " in Finder…" }
                        let process = Process()
                        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                        process.arguments = [script.path, destination.path, source.path]
                        let output = Pipe()
                        process.standardOutput = output
                        process.standardError = output
                        try process.run()
                        var response = output.fileHandleForReading.readDataToEndOfFile()
                        process.waitUntilExit()
                        if response.last == 10 { response.removeLast() }
                        let message = String(decoding: response, as: UTF8.self)
                        guard process.terminationStatus == 0, message.hasPrefix("/") else {
                            if message.contains("(-128)") { stopReason = "Canceled in Finder."; break }
                            if message.contains("(-1743)") {
                                stopReason = "Allow Finder access in System Settings → Privacy & Security → Automation."
                                break
                            }

                            continue
                        }
                        target = URL(fileURLWithPath: message)
                    }
                    guard target.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL.path == destination.resolvingSymlinksInPath().standardizedFileURL.path else {

                        continue
                    }
                    DispatchQueue.main.async { self.checking = session }
                    let errors = try VerifiedFinderMove.verify(source, target, session: session, mark: self.mark, fraction: { value in
                        DispatchQueue.main.async { self.checkFraction = value }
                    }) { text in
                        DispatchQueue.main.async { self.checkFraction = nil; self.status = text }
                    }
                    try session.check()
                    guard errors.isEmpty else { continue }
                    if move {
                        DispatchQueue.main.async { self.checkFraction = nil; self.status = "Final comparison before moving to Trash…" }
                        guard try VerifiedFinderMove.matches(source, target, session: session) else {

                            continue
                        }
                        try session.check()
                        try fm.trashItem(at: source, resultingItemURL: nil)
                    }
                    verified += 1
                } catch is CancellationError {
                    stopReason = "Verification stopped."
                    break
                } catch { continue }
            }
            let summary = "\(verified) of \(files.count) items " + (move ? "verified and moved." : "verified.")
            let report = [stopReason, summary].compactMap { $0 }.joined(separator: " ")
            DispatchQueue.main.async {
                self.busy = false
                self.status = report
                self.checking = nil
                self.refresh()
                library.refresh()
            }
        }
    }
}

private struct ExternalPanel: View {
    @ObservedObject var browser: ExternalBrowser
    @ObservedObject var library: Library
    @State private var naming = false
    @State private var confirmingTrash = false
    @State private var actionFolder: URL?
    @State private var pendingTrash: [URL] = []
    @State private var name = ""
    @State private var nameError = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if browser.volumes.isEmpty {
                Text("Connect a USB drive to browse its folders.").foregroundStyle(.secondary)
            } else {
                HStack {
                    Menu(browser.root?.lastPathComponent ?? "Choose drive") {
                        ForEach(browser.volumes, id: \.self) { url in
                            Button(url.lastPathComponent) { browser.select(url) }
                        }
                    }.fixedSize()
                    Button { if let folder = browser.folder { browser.navigate(folder.deletingLastPathComponent()) } } label: {
                        Image(systemName: "arrow.up")
                    }.disabled(browser.folder?.path == browser.root?.path).help("Parent folder")
                    Text(browser.folder?.path ?? "").lineLimit(1).truncationMode(.middle).font(.caption)
                    Spacer()
                    Text(library.selectedFiles.isEmpty ? "Select downloads" : "\(library.selectedFiles.count) selected").font(.caption).foregroundStyle(.secondary)
                    Button("Copy Here") { browser.transfer(library.selectedFiles, move: false, library: library) }
                        .disabled(browser.busy || library.selectedFiles.isEmpty)
                    Button("Move Here") { browser.transfer(library.selectedFiles, move: true, library: library) }
                        .disabled(browser.busy || library.selectedFiles.isEmpty)
                }
                HStack {
                    Button {
                        actionFolder = browser.folder
                        name = ""
                        nameError = ""
                        naming = true
                    } label: { Label("New Folder", systemImage: "folder.badge.plus") }
                    Button(browser.selectedFiles.count == browser.files.count && !browser.files.isEmpty ? "Deselect All" : "Select All") {
                        browser.selectedFiles = browser.selectedFiles.count == browser.files.count ? [] : browser.files
                    }.disabled(browser.files.isEmpty)
                    Button {
                        actionFolder = browser.folder
                        pendingTrash = browser.selectedFiles
                        confirmingTrash = true
                    } label: { Label("Move to Trash", systemImage: "trash") }
                        .disabled(browser.selectedFiles.isEmpty)
                    Spacer()
                    if let session = browser.checking {
                        Button(browser.recovering ? "Stop Recovery" : "Stop Checking") { session.stop() }
                    } else {
                        Button("Check Videos") { browser.checkSelectedVideos() }
                            .disabled(browser.busy || browser.selectedFiles.isEmpty)
                        Button("Recover Selected") { browser.recoverVideos(browser.selectedRecoveryVideos) }
                            .disabled(browser.busy || browser.selectedRecoveryVideos.isEmpty)
                            .help("Check selected videos and save separate verified copies of damaged files")
                    }
                    Text(browser.selectedFiles.isEmpty ? "\(browser.files.count) items" : "\(browser.selectedFiles.count) selected on USB")
                        .foregroundStyle(.secondary).font(.caption)
                }.controlSize(.small)
                if !browser.listingError.isEmpty { Text(browser.listingError).foregroundStyle(.secondary) }
                else if browser.files.isEmpty { Text("This folder is empty.").foregroundStyle(.secondary).padding(.vertical, 12) }
                else { FileTable(library: browser).frame(minHeight: 100, idealHeight: 170, maxHeight: 220) }
            }
            if browser.checking != nil {
                HStack {
                    if let fraction = browser.checkFraction {
                        ProgressView(value: fraction).progressViewStyle(.linear)
                        Text(fraction, format: .percent.precision(.fractionLength(0))).font(.caption.monospacedDigit())
                    } else { ProgressView().progressViewStyle(.linear) }
                }
            }
            if !browser.status.isEmpty {
                Text(browser.status).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }.padding(.vertical, 4)
        .sheet(isPresented: $naming) {
            VStack(alignment: .leading, spacing: 12) {
                Text("New folder on USB").font(.headline)
                TextField("Folder name", text: $name)
                if !nameError.isEmpty { Text(nameError).foregroundStyle(.red) }
                HStack {
                    Spacer()
                    Button("Cancel") { naming = false }.keyboardShortcut(.cancelAction)
                    Button("Create") {
                        do { try browser.createFolder(name, in: actionFolder); naming = false }
                        catch { nameError = error.localizedDescription }
                    }.keyboardShortcut(.defaultAction)
                }
            }.padding().frame(width: 340)
        }
        .alert("Move \(pendingTrash.count) selected USB item(s) to Trash?", isPresented: $confirmingTrash) {
            Button("Cancel", role: .cancel) {}
            Button("Move to Trash", role: .destructive) { browser.trash(pendingTrash, in: actionFolder) }
        } message: { Text(actionFolder?.path ?? "") }


    }
}
