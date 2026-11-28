import AppKit
import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var vm: CoulsonViewModel
    @State private var tokenInput = ""
    @State private var domainInput = ""
    @State private var importDomainInput = ""
    @State private var tunnelNameInput = ""
    @State private var isConnecting = false
    @State private var showSignOutConfirm = false
    @State private var showDestroyConfirm = false
    @State private var showTokenImport = false
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        Form {
            // MARK: - General

            Section {
                Toggle("Launch at Login", isOn: $launchAtLogin)
                    .disabled(!DaemonManager.isProductionApp)
                    .onChange(of: launchAtLogin) { newValue in
                        do {
                            if newValue {
                                try SMAppService.mainApp.register()
                            } else {
                                try SMAppService.mainApp.unregister()
                            }
                        } catch {
                            vm.errorMessage = "Failed to update login item: \(error.localizedDescription)"
                            launchAtLogin = !newValue
                        }
                    }

                if let version = vm.daemonManager.daemonVersion {
                    LabeledContent("Daemon Version", value: version)
                }

                LabeledContent("Command Line") {
                    Button(vm.daemonManager.isCliInstalled ? "Uninstall CLI" : "Install CLI") {
                        do {
                            if vm.daemonManager.isCliInstalled {
                                try vm.daemonManager.uninstallCLI()
                            } else {
                                try vm.daemonManager.installCLI()
                            }
                            vm.objectWillChange.send()
                        } catch {
                            vm.errorMessage = error.localizedDescription
                        }
                    }
                }
            } header: {
                Text("General")
            } footer: {
                if !DaemonManager.isProductionApp {
                    Text("Launch at Login requires the Coulson.app bundle.")
                }
            }

            // MARK: - Cloudflare

            Section {
                cloudflareAccountRow
            } header: {
                Text("Cloudflare")
            } footer: {
                Text("Sign in to publish apps on your own domain. Quick tunnels (random trycloudflare.com URLs) need no account.")
            }

            // MARK: - Global Tunnel

            Section {
                if vm.globalTunnelConnected {
                    connectedRows
                } else if vm.globalTunnelConfigured {
                    disconnectedConfiguredRows
                } else {
                    setupRows
                }
            } header: {
                Text("Global Tunnel")
            } footer: {
                Text("Serve every app at appname.\(exampleDomain). An app can instead get its own hostname under Tunnel > Custom.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
        .alert("Error", isPresented: Binding(
            get: { vm.errorMessage != nil },
            set: { if !$0 { vm.errorMessage = nil } }
        )) {
            Button("OK") { vm.errorMessage = nil }
        } message: {
            Text(vm.errorMessage ?? "")
        }
        .confirmationDialog(
            "Sign out of Cloudflare?",
            isPresented: $showSignOutConfirm,
            titleVisibility: .visible
        ) {
            Button("Sign Out", role: .destructive) {
                Task { await vm.signOutOfCloudflare() }
            }
        } message: {
            Text("Running tunnels keep working. Creating or removing tunnels needs you to sign in again.")
        }
        .confirmationDialog(
            "Remove the global tunnel?",
            isPresented: $showDestroyConfirm,
            titleVisibility: .visible
        ) {
            Button("Remove Tunnel", role: .destructive) {
                Task { await vm.destroyGlobalTunnel(localOnly: false) }
            }
            Button("Only Forget on This Mac") {
                Task { await vm.destroyGlobalTunnel(localOnly: true) }
            }
        } message: {
            Text("A tunnel Coulson created is deleted on Cloudflare together with its DNS record. A tunnel you imported with a token is only forgotten.")
        }
    }

    private var exampleDomain: String {
        vm.namedTunnelDomain ?? vm.cfZoneName ?? "example.com"
    }

    // MARK: - Cloudflare Account

    @ViewBuilder
    private var cloudflareAccountRow: some View {
        HStack(spacing: 12) {
            Image(systemName: "cloud.fill")
                .font(.system(size: 20))
                .foregroundStyle(vm.cfSignedIn ? Color.orange : Color.secondary)
                .frame(width: 32)
            VStack(alignment: .leading, spacing: 2) {
                if vm.cfSignedIn {
                    Text("Signed in to Cloudflare").font(.headline)
                    Text(signedInDetail)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else if vm.cfLoginPending {
                    Text("Waiting for sign-in…").font(.headline)
                    Text("Finish in your browser and choose the domain to use.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Not signed in").font(.headline)
                    if let error = vm.cfLoginError {
                        Text(error)
                            .font(.callout)
                            .foregroundStyle(.red)
                            .lineLimit(2)
                    } else {
                        Text("You choose one domain while signing in.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
            if vm.cfSignedIn {
                Button("Sign Out…") { showSignOutConfirm = true }
            } else if vm.cfLoginPending {
                ProgressView().controlSize(.small)
                Button("Open Again") { Task { await vm.signInToCloudflare() } }
            } else {
                Button("Sign In…") { Task { await vm.signInToCloudflare() } }
                    .disabled(!vm.isHealthy)
            }
        }
        .padding(.vertical, 4)
    }

    private var signedInDetail: String {
        switch (vm.cfZoneName, vm.cfMethod) {
        case (let zone?, _): return zone
        case (nil, "api_token"): return "with an API token"
        default: return "Cloudflare account"
        }
    }

    // MARK: - Tunnel: Connected

    @ViewBuilder
    private var connectedRows: some View {
        LabeledContent("Status") {
            HStack(spacing: 6) {
                Circle().fill(.green).frame(width: 8, height: 8)
                Text("Connected").foregroundStyle(.green)
            }
        }

        if let domain = vm.namedTunnelDomain {
            LabeledContent("Domain") {
                Text(domain).font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
            }
        }

        if let cname = vm.globalTunnelCnameTarget {
            LabeledContent("CNAME Target") {
                HStack(spacing: 6) {
                    Text(cname).font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(cname, forType: .string)
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .help("Copy CNAME target")
                }
            }
        }

        HStack {
            Button {
                Task {
                    isConnecting = true
                    await vm.disconnectGlobalTunnel()
                    isConnecting = false
                }
            } label: {
                Text("Disconnect")
            }
            .disabled(isConnecting || vm.tunnelOperationInProgress)
            Spacer()
            removeTunnelButton
        }
    }

    private var removeTunnelButton: some View {
        Button(role: .destructive) {
            showDestroyConfirm = true
        } label: {
            if vm.tunnelOperationInProgress {
                ProgressView().controlSize(.small)
            } else {
                Text("Remove Tunnel…")
            }
        }
        .disabled(vm.tunnelOperationInProgress)
    }

    // MARK: - Tunnel: Disconnected (configured)

    @ViewBuilder
    private var disconnectedConfiguredRows: some View {
        LabeledContent("Status") {
            HStack(spacing: 6) {
                Circle().fill(.orange).frame(width: 8, height: 8)
                Text("Disconnected").foregroundStyle(.secondary)
            }
        }

        if let domain = vm.namedTunnelDomain {
            LabeledContent("Domain") {
                Text(domain).font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
            }
        }

        HStack {
            Button {
                Task {
                    isConnecting = true
                    await vm.reconnectGlobalTunnel()
                    isConnecting = false
                }
            } label: {
                Text("Reconnect")
            }
            .disabled(isConnecting || vm.tunnelOperationInProgress)
            Spacer()
            removeTunnelButton
        }
    }

    // MARK: - Tunnel: Setup

    @ViewBuilder
    private var setupRows: some View {
        if vm.cfSignedIn {
            TextField("Domain", text: $domainInput, prompt: Text(vm.cfZoneName ?? "example.com"))
            if let warning = certificateWarning {
                Text(warning)
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            TextField("Tunnel Name", text: $tunnelNameInput, prompt: Text(vm.defaultTunnelName))
            Button {
                Task {
                    await vm.createGlobalTunnel(domain: setupDomain, tunnelName: setupTunnelName)
                    if vm.globalTunnelConfigured {
                        domainInput = ""
                        tunnelNameInput = ""
                    }
                }
            } label: {
                HStack {
                    if vm.tunnelOperationInProgress {
                        ProgressView().controlSize(.small)
                    }
                    Text("Create Tunnel")
                }
            }
            .disabled(setupDomain.isEmpty || vm.tunnelOperationInProgress)
        } else {
            Text("Sign in to Cloudflare above to create the tunnel and its DNS record automatically.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }

        DisclosureGroup("Use an existing tunnel token", isExpanded: $showTokenImport) {
            SecureField("Tunnel Token", text: $tokenInput)
                .font(.system(.body, design: .monospaced))
            TextField("Domain", text: $importDomainInput, prompt: Text("example.com"))
            Button {
                Task {
                    await vm.importGlobalTunnel(
                        token: tokenInput.trimmingCharacters(in: .whitespacesAndNewlines),
                        domain: importDomainInput.trimmingCharacters(in: .whitespaces)
                    )
                    if vm.globalTunnelConfigured {
                        tokenInput = ""
                        importDomainInput = ""
                    }
                }
            } label: {
                Text("Connect")
            }
            .disabled(tokenInput.isEmpty || importDomainInput.isEmpty || vm.tunnelOperationInProgress)
            Text("You route *.domain to this tunnel yourself in the Cloudflare dashboard.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var setupDomain: String {
        let typed = domainInput.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? (vm.cfZoneName ?? "") : typed
    }

    private var setupTunnelName: String {
        let typed = tunnelNameInput.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? vm.defaultTunnelName : typed
    }

    /// Cloudflare's free certificate covers one level of subdomains only.
    private var certificateWarning: String? {
        guard let zone = vm.cfZoneName else { return nil }
        let domain = setupDomain
        guard domain != zone, domain.hasSuffix(".\(zone)") else { return nil }
        return "The free certificate covers *.\(zone) only; *.\(domain) needs an advanced certificate."
    }
}
