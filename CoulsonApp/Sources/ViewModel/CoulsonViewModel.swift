import AppKit
import Foundation
import Network
import SwiftUI

/// Directory name matching Rust's `DIR_NAME`: debug builds use "coulson-dev".
#if DEBUG
private let dirName = "coulson-dev"
#else
private let dirName = "coulson"
#endif

@MainActor
final class CoulsonViewModel: ObservableObject {
    @Published var apps: [AppRecord] = []
    @Published var appStatuses: [Int: AppRuntimeStatus] = [:]
    @Published var warnings: ScanWarningsFile?
    @Published var isHealthy = false
    @Published var namedTunnelDomain: String?
    @Published var globalTunnelConnected = false
    @Published var globalTunnelConfigured = false
    @Published var globalTunnelCnameTarget: String?
    @Published var errorMessage: String?
    @Published var pendingDestination: String?

    // Cloudflare sign-in (see `cloudflare.status`)
    @Published var cfSignedIn = false
    @Published var cfZoneName: String?
    /// "browser" or "api_token"
    @Published var cfMethod: String?
    @Published var cfLoginPending = false
    @Published var cfLoginError: String?
    /// Set while a tunnel create/destroy runs, to disable the controls.
    @Published var tunnelOperationInProgress = false

    let client: UDSControlClient
    let domainSuffix: String
    @Published var proxyPort: Int?
    @Published var httpsPort: Int?
    @Published var useDefaultHttpPort = false
    @Published var useDefaultHttpsPort = false
    @Published var runtimeDir: String
    let daemonManager: DaemonManager
    private var autoRefreshTask: Task<Void, Never>?
    private let pathMonitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "coulson.network-monitor")
    private var networkDebounceTask: Task<Void, Never>?

    /// XDG-aware runtime directory fallback (before ping response is available).
    nonisolated static var defaultRuntimeDir: String {
        let base = ProcessInfo.processInfo.environment["XDG_RUNTIME_DIR"]
            ?? ProcessInfo.processInfo.environment["TMPDIR"]
            ?? "/tmp"
        return (base as NSString).appendingPathComponent(dirName)
    }

    /// XDG-aware config directory fallback.
    static var defaultCertsDir: String {
        let base = ProcessInfo.processInfo.environment["XDG_CONFIG_HOME"]
            ?? (NSHomeDirectory() + "/.config")
        return (base as NSString).appendingPathComponent("\(dirName)/certs")
    }

    /// XDG-aware state directory fallback (matches Rust default for socket).
    static var defaultStateDir: String {
        let base = ProcessInfo.processInfo.environment["XDG_STATE_HOME"]
            ?? (NSHomeDirectory() + "/.local/state")
        return (base as NSString).appendingPathComponent(dirName)
    }

    init(client: UDSControlClient? = nil) {
        let defaultRuntime = Self.defaultRuntimeDir
        let socket = ProcessInfo.processInfo.environment["COULSON_CONTROL_SOCKET"]
            ?? (Self.defaultStateDir as NSString).appendingPathComponent("coulson.sock")
        self.client = client ?? UDSControlClient(socketPath: socket)
        self.domainSuffix = ProcessInfo.processInfo.environment["COULSON_DOMAIN_SUFFIX"]
            ?? "coulson.local"
        if let listen = ProcessInfo.processInfo.environment["COULSON_LISTEN_HTTP"],
           let portStr = listen.split(separator: ":").last,
           let port = Int(portStr) {
            self.proxyPort = port
        } else {
            self.proxyPort = nil
        }
        self.runtimeDir = defaultRuntime
        self.daemonManager = DaemonManager(client: self.client)
        startNetworkMonitor()
    }

    /// Watch for network path changes on physical interfaces (Wi-Fi, Ethernet)
    /// and notify the daemon so it can re-register mDNS records with the correct IP.
    private func startNetworkMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let hasPhysical = path.availableInterfaces.contains {
                $0.type == .wifi || $0.type == .wiredEthernet
            }
            guard hasPhysical else { return }
            Task { @MainActor in
                self.scheduleNetworkNotify()
            }
        }
        pathMonitor.start(queue: monitorQueue)
    }

    /// Debounce rapid NWPathMonitor callbacks into a single RPC call.
    private func scheduleNetworkNotify() {
        networkDebounceTask?.cancel()
        networkDebounceTask = Task {
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled, isHealthy else { return }
            _ = try? client.request(method: "network.changed", params: [:])
        }
    }

    func tunnelURL(for app: AppRecord) -> String? {
        guard app.tunnelMode != "none", let tunnelDomain = namedTunnelDomain else { return nil }
        let dotSuffix = ".\(domainSuffix)"
        let prefix = app.domain.hasSuffix(dotSuffix)
            ? String(app.domain.dropLast(dotSuffix.count))
            : app.domain
        return "https://\(prefix).\(tunnelDomain)"
    }

    func globalTunnelURL(for app: AppRecord) -> String? {
        guard globalTunnelConnected, let tunnelDomain = namedTunnelDomain else { return nil }
        let dotSuffix = ".\(domainSuffix)"
        let prefix = app.domain.hasSuffix(dotSuffix)
            ? String(app.domain.dropLast(dotSuffix.count))
            : app.domain
        return "https://\(prefix).\(tunnelDomain)"
    }

    // MARK: - Computed

    func status(for app: AppRecord) -> AppRuntimeState {
        guard isHealthy else { return .unknown }
        return appStatuses[app.id]?.state ?? .unknown
    }

    func statusDetail(for app: AppRecord) -> String {
        let state = status(for: app)
        if state == .failed, let error = appStatuses[app.id]?.lastError {
            return error.summary
        }
        return state.label
    }

    func keepAwakeLabel(for app: AppRecord) -> String? {
        guard isHealthy, app.enabled else { return nil }
        return appStatuses[app.id]?.keepAwake?.remainingLabel()
    }

    var localWebURLs: LocalWebURLs {
        LocalWebURLs(
            httpPort: proxyPort,
            httpsPort: httpsPort,
            useDefaultHttpPort: useDefaultHttpPort,
            useDefaultHttpsPort: useDefaultHttpsPort
        )
    }

    var subtitle: String {
        let ready = apps.filter { status(for: $0) == .ready }.count
        return isHealthy ? "\(ready)/\(apps.count) ready" : "daemon offline"
    }

    var warningLines: [String] {
        guard let scan = warnings?.scan else { return [] }
        return (scan.conflictDomains + scan.parseWarnings).prefix(8).map { $0 }
    }

    var warningSummary: String {
        guard let scan = warnings?.scan else { return "No warnings file yet." }
        return scan.hasIssues ? "\(scan.warningCount) warnings" : "No issues detected."
    }

    var sortedApps: [AppRecord] {
        apps.sorted { $0.name < $1.name }
    }

    // MARK: - Auto Refresh

    func startAutoRefresh() async {
        if autoRefreshTask != nil { return }
        autoRefreshTask = Task { [weak self] in
            guard let self else { return }
            await self.refreshAll()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                await self.refreshAll()
            }
        }
    }

    func stopAutoRefresh() {
        autoRefreshTask?.cancel()
        autoRefreshTask = nil
    }

    // MARK: - Data Fetching

    func refreshAll() async {
        async let a: Void = refreshApps()
        async let w: Void = refreshWarnings()
        async let h: Void = refreshHealth()
        async let t: Void = refreshNamedTunnel()
        async let p: Void = refreshAppStatuses()
        async let c: Void = refreshCloudflare()
        _ = await (a, w, h, t, p, c)
    }

    func refreshApps() async {
        do {
            let response = try client.request(method: "app.list", params: [:])
            let data = try JSONSerialization.data(withJSONObject: response, options: [])
            let parsed = try JSONDecoder().decode(AppListResponse.self, from: data)
            apps = parsed.apps
        } catch {
            apps = []
        }
    }

    func refreshWarnings() async {
        do {
            let response = try client.request(method: "apps.warnings", params: [:])
            let data = try JSONSerialization.data(withJSONObject: response, options: [])
            let parsed = try JSONDecoder().decode(WarningsResponse.self, from: data)
            warnings = parsed.warnings
        } catch {
            warnings = nil
        }
    }

    func refreshAppStatuses() async {
        do {
            let response = try client.request(method: "app.status", params: [:])
            let data = try JSONSerialization.data(withJSONObject: response, options: [])
            let parsed = try JSONDecoder().decode(AppStatusResponse.self, from: data)
            appStatuses = Dictionary(uniqueKeysWithValues: parsed.apps.map { ($0.appID, $0) })
        } catch {
            appStatuses = [:]
        }
    }

    func retryStart(app: AppRecord) async {
        do {
            let client = self.client
            _ = try await Task.detached {
                try client.request(method: "process.start", params: ["app_id": app.id])
            }.value
        } catch {
            errorMessage = error.localizedDescription
        }
        await refreshAll()
    }

    func setKeepAwake(app: AppRecord, choice: KeepAwakeChoice) async {
        do {
            let client = self.client
            _ = try await Task.detached {
                try client.request(method: "app.keep_awake", params: choice.parameters(appID: app.id))
            }.value
        } catch {
            errorMessage = error.localizedDescription
        }
        await refreshAll()
    }

    func refreshHealth() async {
        do {
            let result = try client.request(method: "health.ping", params: [:])
            isHealthy = true
            daemonManager.updateFromPing(version: result["version"] as? String)
            if let port = result["http_port"] as? Int {
                proxyPort = port
            }
            httpsPort = result["https_port"] as? Int
            useDefaultHttpPort = result["use_default_http_port"] as? Bool ?? false
            useDefaultHttpsPort = result["use_default_https_port"] as? Bool ?? false
            if let dir = result["runtime_dir"] as? String {
                runtimeDir = dir
            }
        } catch {
            isHealthy = false
            daemonManager.updateFromPing(version: nil)
        }
    }

    func refreshNamedTunnel() async {
        do {
            let response = try client.request(method: "named_tunnel.status", params: [:])
            let connected = response["connected"] as? Bool ?? false
            let configured = response["configured"] as? Bool ?? connected
            globalTunnelConnected = connected
            globalTunnelConfigured = configured
            globalTunnelCnameTarget = response["cname_target"] as? String
            if let domain = response["domain"] as? String {
                namedTunnelDomain = domain
            } else {
                namedTunnelDomain = nil
            }
        } catch {
            globalTunnelConnected = false
            globalTunnelConfigured = false
            globalTunnelCnameTarget = nil
            namedTunnelDomain = nil
        }
    }

    /// Run an RPC off the main actor: tunnel operations wait on Cloudflare.
    private func requestInBackground(_ method: String, _ params: [String: Any]) async throws -> [String: Any] {
        let client = self.client
        return try await Task.detached {
            try client.request(method: method, params: params)
        }.value
    }

    func refreshCloudflare() async {
        do {
            let st = try await requestInBackground("cloudflare.status", [:])
            cfSignedIn = st["signed_in"] as? Bool ?? false
            cfZoneName = st["zone_name"] as? String
            cfMethod = st["method"] as? String
            cfLoginPending = st["login_pending"] as? Bool ?? false
            cfLoginError = st["login_error"] as? String
        } catch {
            cfSignedIn = false
            cfZoneName = nil
            cfMethod = nil
            cfLoginPending = false
        }
    }

    // MARK: - Actions

    func setEnabled(app: AppRecord, enabled: Bool) async {
        let method = enabled ? "app.start" : "app.stop"
        do {
            _ = try client.request(method: method, params: ["app_id": app.id])
            await refreshAll()
        } catch {
            errorMessage = error.localizedDescription
            await refreshAll()
        }
    }

    func updateApp(app: AppRecord, params: [String: Any]) async {
        var allParams: [String: Any] = ["app_id": app.id]
        for (k, v) in params { allParams[k] = v }
        do {
            _ = try client.request(method: "app.update", params: allParams)
            await refreshAll()
        } catch {
            errorMessage = error.localizedDescription
            await refreshAll()
        }
    }

    func deleteApp(_ app: AppRecord) async -> Bool {
        do {
            _ = try client.request(method: "app.delete", params: ["app_id": app.id])
            await refreshAll()
            return true
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }

    func disconnectGlobalTunnel() async {
        do {
            _ = try client.request(method: "named_tunnel.disconnect", params: [:])
            await refreshNamedTunnel()
        } catch {
            errorMessage = error.localizedDescription
            await refreshNamedTunnel()
        }
    }

    func reconnectGlobalTunnel() async {
        do {
            _ = try client.request(method: "named_tunnel.connect", params: [:])
            await refreshNamedTunnel()
        } catch {
            errorMessage = error.localizedDescription
            await refreshNamedTunnel()
        }
    }

    // MARK: - Cloudflare

    /// Open the browser sign-in; `refreshCloudflare` picks up the result.
    func signInToCloudflare() async {
        do {
            let result = try await requestInBackground("cloudflare.login", [:])
            if let url = (result["login_url"] as? String).flatMap(URL.init(string:)) {
                NSWorkspace.shared.open(url)
            }
            cfLoginPending = true
            cfLoginError = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func signOutOfCloudflare() async {
        do {
            _ = try await requestInBackground("cloudflare.logout", [:])
        } catch {
            errorMessage = error.localizedDescription
        }
        await refreshCloudflare()
    }

    /// Run a tunnel create/destroy, reporting errors; returns the result.
    @discardableResult
    private func tunnelOperation(_ method: String, _ params: [String: Any]) async -> [String: Any]? {
        tunnelOperationInProgress = true
        defer { tunnelOperationInProgress = false }
        do {
            let result = try await requestInBackground(method, params)
            await refreshAll()
            return result
        } catch {
            errorMessage = error.localizedDescription
            await refreshAll()
            return nil
        }
    }

    /// Surface teardown warnings (e.g. a tunnel left on Cloudflare).
    private func reportTeardown(_ result: [String: Any]?) {
        if let warnings = result?["warnings"] as? [String], !warnings.isEmpty {
            errorMessage = warnings.joined(separator: "\n")
        }
    }

    func createGlobalTunnel(domain: String, tunnelName: String) async {
        await tunnelOperation("named_tunnel.create", ["domain": domain, "tunnel_name": tunnelName])
    }

    func importGlobalTunnel(token: String, domain: String) async {
        await tunnelOperation("named_tunnel.import", ["token": token, "domain": domain])
    }

    func destroyGlobalTunnel(localOnly: Bool) async {
        let result = await tunnelOperation(localOnly ? "named_tunnel.forget" : "named_tunnel.destroy", [:])
        reportTeardown(result)
    }

    /// Give the app its own tunnel at `hostname`: created with the Cloudflare
    /// sign-in, or imported when a tunnel token is given.
    func setAppHostname(app: AppRecord, hostname: String, token: String?) async -> Bool {
        var params: [String: Any] = ["app_id": app.id, "domain": hostname]
        if let token, !token.isEmpty { params["token"] = token }
        return await tunnelOperation("tunnel.app_named", params) != nil
    }

    func destroyAppTunnel(app: AppRecord, localOnly: Bool) async {
        let result = await tunnelOperation(
            localOnly ? "tunnel.app_forget" : "tunnel.app_destroy",
            ["app_id": app.id]
        )
        reportTeardown(result)
    }

    /// Default name for a new tunnel: coulson-<this Mac>.
    var defaultTunnelName: String {
        let host = ProcessInfo.processInfo.hostName
            .replacingOccurrences(of: ".local", with: "")
            .lowercased()
        let slug = String(host.map { $0.isLetter || $0.isNumber ? $0 : "-" })
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return "coulson-\(slug.isEmpty ? "local" : slug)"
    }

    func createApp(params: [String: Any]) async -> Int? {
        do {
            let response = try client.request(method: "app.create", params: params)
            await refreshAll()
            if let app = response["app"] as? [String: Any],
               let appId = app["id"] as? Int {
                return appId
            }
            errorMessage = "Unexpected response: missing app id"
            return nil
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    enum DropResult {
        case created(appId: Int)
        case detectionFailed
        case error(String)
    }

    func createAppFromDrop(folderPath: String) async -> DropResult {
        do {
            let response = try client.request(method: "app.create_from_folder", params: ["path": folderPath])
            await refreshAll()
            if let app = response["app"] as? [String: Any],
               let appId = app["id"] as? Int {
                return .created(appId: appId)
            }
            errorMessage = "Unexpected response: missing app id"
            return .error("Unexpected response: missing app id")
        } catch {
            if let clientErr = error as? UDSControlClient.ClientError,
               clientErr.rpcCode == "detection_failed" {
                return .detectionFailed
            }
            errorMessage = error.localizedDescription
            return .error(error.localizedDescription)
        }
    }

    func app(byId id: Int) -> AppRecord? {
        apps.first { $0.id == id }
    }
}
