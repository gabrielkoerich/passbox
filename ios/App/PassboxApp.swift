/**
 * The phone's half of passbox: a second approver for the Mac's Touch ID prompt. A Status tab, which
 * shows the request the Mac is waiting on and answers it with Face ID, and a Settings tab of facts
 * about the pairing. The protocol and both boxes are in PassboxCore. This target adds the Secure
 * Enclave key, the keychain, the tailnet connection and the screen
 **/

import SwiftUI

@main
struct PassboxApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = Model()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .onAppear {
                    model.start()
                    delegate.onToken = { token in
                        Task { await model.registered(token) }
                    }
                    Task { await model.askForNotifications() }
                }
        }
        // The Mac is asked only while the app is on screen. iOS gives it no way to listen otherwise.
        // Face ID makes the app inactive, not background, and a request can change under it
        .onChange(of: phase) { _, now in
            switch now {
            case .active: model.start()
            case .background: model.stop()
            default: break
            }
        }
    }
}
