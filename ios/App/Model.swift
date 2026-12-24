/**
 * Everything the two screens show. While the app is on screen it keeps one call open to the Mac,
 * which the Mac answers the moment a prompt needs the phone, so a request appears without the app
 * asking every second. Nothing runs in the background: iOS does not let an app listen there, and
 * the notification that would wake it is not built yet
 **/

import Foundation
import PassboxCore
import SwiftUI
import UserNotifications

@MainActor
final class Model: ObservableObject {
    /// Nil until a Mac is paired, which decides which of the two faces the screen shows
    @Published private(set) var pairing: Pairing?
    /// The request the Mac is waiting on
    @Published private(set) var request: Pending?
    /// Pairing, approving or refusing, so a button cannot be pressed twice
    @Published private(set) var busy = false
    /// The last thing that went wrong, in the Mac's words where it had any
    @Published private(set) var trouble: String?
    /// When the Mac last answered, and nil while it has not
    @Published private(set) var lastContact: Date?
    /// The key's code while a pairing waits on the Mac, to compare with the Mac's prompt
    @Published private(set) var fingerprint: String?
    /// Why notifications are not set up, when the relay or the Mac refused
    @Published private(set) var notificationTrouble: String?
    /// Set for a moment after an approval, so the screen can say so
    @Published private(set) var approved = false
    /// Set for a moment when the Mac had stopped waiting before the answer reached it
    @Published private(set) var ended = false

    private var watcher: Task<Void, Never>?
    /// The request this phone last answered, which a poll already on its way may still carry
    private var answered: String?
    /// The device token iOS gave this launch, kept until there is a Mac to hand it to
    private var deviceToken: String?

    init() {
        pairing = Pairing.load()
        #if DEBUG
            if let state = Demo.state {
                show(state)
            }
        #endif
    }

    #if DEBUG
        /// One screen's state with no Mac behind it, for screenshots
        private func show(_ state: String) {
            if state == "pairing" {
                busy = true
                fingerprint = "EE 5C 83"
                return
            }
            pairing = Pairing(
                host: "macbook-pro", mac: "macbook-pro", phone: "iphone", token: "",
                keyBlob: Data(), added: Date().addingTimeInterval(-86_400 * 3))
            lastContact = Date()
            if state == "request" {
                let since = Int(Date().timeIntervalSince1970) - 20
                let json = """
                    {"id":"demo","reason":"release the password for github/token to claude-code",\
                    "since":\(since),"key":"","ephemeral":"","ciphertext":""}
                    """
                request = try? JSONDecoder().decode(Pending.self, from: Data(json.utf8))
            }
        }
    #endif

    var reachable: Bool { lastContact != nil && trouble == nil }

    private func client(_ pairing: Pairing) -> Client {
        Client(transport: Tailnet(host: pairing.host), token: pairing.token)
    }

    // MARK: Watching the Mac

    func start() {
        guard watcher == nil, let pairing else {
            return
        }
        #if DEBUG
            if Demo.state != nil {
                return
            }
        #endif
        let mac = client(pairing)
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else {
                    return
                }
                await self.look(mac)
            }
        }
    }

    /// The Mac may move on while the app is away, so the next look decides what is on screen
    func stop() {
        watcher?.cancel()
        watcher = nil
        request = nil
        trouble = nil
        lastContact = nil
    }

    /// One look at the Mac, held open until the waiting request differs from the one on screen,
    /// so a new request and the Mac answering one itself both show at once
    private func look(_ client: Client) async {
        do {
            let found = try await client.pending(wait: 25, seen: request?.id)
            // A reply that lands after the app left the screen would come back as an old request
            guard !Task.isCancelled else {
                return
            }
            lastContact = Date()
            trouble = nil
            if found?.id != request?.id, found == nil || found?.id != answered {
                request = found
            }
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled else {
                return
            }
            trouble = error.localizedDescription
            try? await Task.sleep(for: .seconds(3))
        }
    }

    // MARK: Pairing

    /// The key is made first, since its public half is what the Mac wraps the store key to. The
    /// Mac then waits for a fingerprint, so this can take as long as its owner does
    func pair(host: String, code: String) async {
        let host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !code.isEmpty, !busy else {
            return
        }
        busy = true
        trouble = nil
        defer {
            busy = false
            fingerprint = nil
        }
        do {
            let key = try PhoneKey.make()
            fingerprint = Fingerprint.of(key.publicKey)
            let enrolled = try await Client(transport: Tailnet(host: host))
                .enroll(code: code, publicKey: key.publicKey)
            let paired = Pairing(
                host: host, mac: enrolled.mac, phone: enrolled.phone, token: enrolled.token,
                keyBlob: key.blob, added: Date())
            try paired.save()
            pairing = paired
            // The Mac asks for one approval straight away, to prove the pairing
            start()
            if let deviceToken {
                await registered(deviceToken)
            }
        } catch {
            trouble = error.localizedDescription
        }
    }

    /// The Mac keeps its wrap until `passbox phone rm`, and without this phone's key it is inert
    func forget() {
        stop()
        Pairing.forget()
        pairing = nil
    }

    // MARK: Notifications

    /// Asks once for permission, then for a device token, which arrives at `registered`
    func askForNotifications() async {
        let center = UNUserNotificationCenter.current()
        guard (try? await center.requestAuthorization(options: [.alert, .sound])) == true else {
            return
        }

        UIApplication.shared.registerForRemoteNotifications()
    }

    /// Registers the token with the relay and hands the Mac what the relay gave back. A failure
    /// leaves the app as it was, and it tries again on the next launch
    func registered(_ token: String) async {
        deviceToken = token
        guard var paired = pairing else {
            return
        }

        do {
            let registration = try await Relay.register(token: token, known: paired.relay)
            try await client(paired).notify(
                relay: Relay.address, id: registration.id, secret: registration.secret)
            paired.relay = registration
            try paired.save()
            pairing = paired
        } catch {
            notificationTrouble = error.localizedDescription
        }
    }

    // MARK: Answering

    /// Takes the request its button was drawn for, so one that replaced it is never approved unread
    func approve(_ request: Pending) async {
        guard let pairing, request.id == self.request?.id, !busy else {
            return
        }
        busy = true
        defer { busy = false }
        do {
            let key = try await PhoneKey.open(
                blob: pairing.keyBlob, reason: "Let \(pairing.mac) \(request.reason)")
            try await client(pairing).approve(request, with: key)
            settled(request)
            approved = true
            try? await Task.sleep(for: .seconds(2))
            approved = false
        } catch {
            await failed(request, error, client(pairing))
        }
    }

    func deny(_ request: Pending) async {
        guard let pairing, request.id == self.request?.id, !busy else {
            return
        }
        busy = true
        defer { busy = false }
        do {
            try await client(pairing).deny(request)
            settled(request)
        } catch {
            await failed(request, error, client(pairing))
        }
    }

    /// A newer request may already be on screen, and that one still wants its own answer
    private func settled(_ request: Pending) {
        answered = request.id
        if self.request?.id == request.id {
            self.request = nil
        }
        trouble = nil
    }

    /// Asks the Mac what is waiting now, so a request it dropped does not stay up to be approved
    /// again. One that still waits keeps its card and shows why the answer failed
    private func failed(_ request: Pending, _ error: Error, _ client: Client) async {
        let found: Pending?
        do {
            found = try await client.pending()
        } catch {
            trouble = error.localizedDescription
            return
        }
        // Left the screen meanwhile, and coming back asks again
        guard watcher != nil else {
            return
        }

        self.request = found
        guard found?.id != request.id else {
            trouble = error.localizedDescription
            return
        }

        trouble = nil
        if found == nil {
            ended = true
            try? await Task.sleep(for: .seconds(3))
            ended = false
        }
    }
}
