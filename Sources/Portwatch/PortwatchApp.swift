import PortwatchCore
import ServiceManagement
import SwiftUI
import UserNotifications

func localized(_ key: String) -> String {
  #if DEBUG
    if CommandLine.arguments.contains("--render"),
      let translations = Bundle(
        path: FileManager.default.currentDirectoryPath + "/.build/text/ru.lproj")
    {
      return translations.localizedString(forKey: key, value: key, table: nil)
    }
  #endif
  return Bundle.main.localizedString(forKey: key, value: key, table: nil)
}

final class SessionDelegate: NSObject, NSApplicationDelegate {
  func applicationWillTerminate(_ notification: Notification) {
    AdminSession.shared.terminate()
  }
}

@main struct PortwatchApp: App {
  @NSApplicationDelegateAdaptor(SessionDelegate.self) private var sessionDelegate
  @AppStorage("appearance") var appearance = "system"
  @AppStorage("showDock") var showDock = true
  @State private var store: ServerStore?
  @State private var failed = false
  @State private var monitor = HealthMonitor()
  @State private var selected: UUID?
  @Environment(\.openWindow) private var openWindow

  init() {
    #if DEBUG
      if CommandLine.arguments.contains("--render") {
        DispatchQueue.main.async { renderScreens() }
        return
      }
    #endif
    do {
      let loaded = try ServerStore()
      _store = State(initialValue: loaded)
      _selected = State(initialValue: loaded.library.servers.first?.id)
      let health = HealthMonitor()
      health.store = loaded
      health.configure(loaded.library)
      _monitor = State(initialValue: health)
    } catch { _failed = State(initialValue: true) }
  }
  var body: some Scene {
    Window("Portwatch", id: "main") {
      Group {
        if let store {
          Dashboard(store: store, monitor: monitor, selected: $selected)
            .onChange(of: store.library, initial: true) {
              monitor.configure(store.library)
              AdminSession.shared.validate(store.library.servers)
            }
        } else if failed {
          ContentUnavailableView(localized("Cannot open library or Keychain"), systemImage: "lock")
          Button(localized("Retry")) { start() }
        } else {
          ProgressView()
        }
      }.frame(minWidth: 910, minHeight: 540)
        .preferredColorScheme(
          appearance == "system" ? nil : (appearance == "light" ? .light : .dark))
    }.windowStyle(.hiddenTitleBar).defaultSize(width: 1060, height: 680)
    MenuBarExtra {
      PopoverView(servers: store?.library.servers ?? [], monitor: monitor, selected: $selected) {
        NSApp.activate()
        openWindow(id: "main")
      }.preferredColorScheme(
        appearance == "system" ? nil : (appearance == "light" ? .light : .dark))
    } label: {
      Image(nsImage: monitor.aggregate == .healthy ? Brand.mark : Brand.attention)
        .renderingMode(.template).accessibilityLabel("Portwatch · " + monitor.aggregate.label)
    }
    .menuBarExtraStyle(.window)
    Settings {
      Preferences(showDock: $showDock)
        .frame(width: 440)
        .preferredColorScheme(
          appearance == "system" ? nil : (appearance == "light" ? .light : .dark))
    }
    .onChange(of: showDock, initial: true) {
      NSApp.setActivationPolicy(showDock ? .regular : .accessory)
    }
  }
  private func start() {
    do {
      let loaded = try ServerStore()
      monitor.store = loaded
      store = loaded
      selected = loaded.library.servers.first?.id
    } catch { failed = true }
  }
}

struct Preferences: View {
  @Binding var showDock: Bool
  @AppStorage("appearance") var appearance = "system"
  @AppStorage("alerts") var alerts = false
  @AppStorage("reuseSSH") var reuseSSH = true
  @AppStorage("localClipboardOnly") var localClipboardOnly = false
  @State private var atLogin = SMAppService.mainApp.status == .enabled
  @State private var error = false
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text(localized("Appearance"))
        Spacer()
        Picker(localized("Appearance"), selection: $appearance) {
          Text(localized("System")).tag("system")
          Text(localized("Light")).tag("light")
          Text(localized("Dark")).tag("dark")
        }.labelsHidden().fixedSize()
      }
      Divider()
      switchRow(localized("Show in Dock"), isOn: $showDock)
      switchRow(localized("Notifications"), isOn: $alerts).onChange(of: alerts) {
        if alerts, Bundle.main.bundleIdentifier != nil {
          Task {
            alerts =
              (try? await UNUserNotificationCenter.current().requestAuthorization(options: [
                .alert, .sound,
              ])) == true
          }
        }
      }
      switchRow(
        localized("Open at login"),
        isOn: Binding(
          get: { atLogin },
          set: { enabled in
            do {
              if enabled {
                try SMAppService.mainApp.register()
              } else {
                try SMAppService.mainApp.unregister()
              }
              atLogin = SMAppService.mainApp.status == .enabled
              error = enabled != atLogin
            } catch { self.error = true }
          }))
      if error {
        Button(localized("Review Login Items")) { SMAppService.openSystemSettingsLoginItems() }
      }
      Divider()
      VStack(alignment: .leading, spacing: 5) {
        switchRow(localized("Copy links only on this Mac"), isOn: $localClipboardOnly)
        Text(localized("When off, Universal Clipboard can share links with nearby Apple devices."))
          .font(.callout).foregroundStyle(.secondary)
      }
      Divider()
      VStack(alignment: .leading, spacing: 5) {
        switchRow(localized("Remember SSH login"), isOn: $reuseSSH)
          .onChange(of: reuseSSH) { if !reuseSSH { AdminSession.shared.close() } }
        if AdminSession.shared.active {
          Button(localized("Forget all session logins")) { AdminSession.shared.close() }
        } else {
          Text(
            localized(
              "Passwords stay in memory until you quit. Key file paths are remembered on this Mac.")
          )
          .font(.callout).foregroundStyle(.secondary)
        }
      }
      Divider()
      VStack(alignment: .leading, spacing: 9) {
        Text(localized("About")).font(.headline)
        HStack(spacing: 8) {
          Image(nsImage: Brand.mark).foregroundStyle(.blue).accessibilityHidden(true)
          Text("Portwatch " + Self.appVersion).fontWeight(.medium)
          Spacer(minLength: 8)
          Text("macOS " + Self.systemVersion).foregroundStyle(.secondary)
        }.monospacedDigit().textSelection(.enabled)
      }
    }
    .toggleStyle(.switch)
    .lineLimit(nil)
    .padding(20)
    .fixedSize(horizontal: false, vertical: true)
  }

  private func switchRow(_ title: String, isOn: Binding<Bool>) -> some View {
    HStack(spacing: 10) {
      Text(title).fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
      Toggle(title, isOn: isOn).labelsHidden().fixedSize()
    }.accessibilityElement(children: .combine)
  }

  static var appVersion: String {
    Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
  }

  static var systemVersion: String {
    let os = ProcessInfo.processInfo.operatingSystemVersion
    return "\(os.majorVersion).\(os.minorVersion)"
      + (os.patchVersion == 0 ? "" : ".\(os.patchVersion)")
  }
}
