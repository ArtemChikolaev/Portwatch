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

@main struct PortwatchApp: App {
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
      health.foreground = false
      health.configure(loaded.library)
      _monitor = State(initialValue: health)
    } catch { _failed = State(initialValue: true) }
  }
  var body: some Scene {
    Window("Portwatch", id: "main") {
      Group {
        if let store {
          Dashboard(store: store, monitor: monitor, selected: $selected)
            .onAppear { monitor.foreground = true }
            .onDisappear { monitor.foreground = false }
            .onChange(of: store.library, initial: true) { monitor.configure(store.library) }
        } else if failed {
          ContentUnavailableView(localized("Cannot open library or Keychain"), systemImage: "lock")
          Button(localized("Retry")) { start() }
        } else {
          ProgressView()
        }
      }.frame(minWidth: 800, minHeight: 480)
    }.defaultSize(width: 1050, height: 640)
    MenuBarExtra {
      PopoverView(servers: store?.library.servers ?? [], monitor: monitor, selected: $selected) {
        NSApp.activate()
        openWindow(id: "main")
      }
    } label: {
      Image(systemName: monitor.aggregate.symbol).accessibilityLabel(monitor.aggregate.label)
    }
    .menuBarExtraStyle(.window)
    Settings { Preferences(showDock: $showDock) }
      .onChange(of: showDock, initial: true) {
        NSApp.setActivationPolicy(showDock ? .regular : .accessory)
      }
  }
  private func start() {
    do {
      let loaded = try ServerStore()
      store = loaded
      selected = loaded.library.servers.first?.id
    } catch { failed = true }
  }
}

struct Preferences: View {
  @Binding var showDock: Bool
  @AppStorage("alerts") var alerts = false
  @State private var atLogin = SMAppService.mainApp.status == .enabled
  @State private var error = false
  var body: some View {
    Form {
      Toggle(localized("Show in Dock"), isOn: $showDock)
      Toggle(localized("Notifications"), isOn: $alerts).onChange(of: alerts) {
        if alerts, Bundle.main.bundleIdentifier != nil {
          Task {
            alerts =
              (try? await UNUserNotificationCenter.current().requestAuthorization(options: [
                .alert, .sound,
              ])) == true
          }
        }
      }
      Toggle(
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
    }.padding().frame(width: 340)
  }
}
