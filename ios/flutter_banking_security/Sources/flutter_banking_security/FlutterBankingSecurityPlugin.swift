import Flutter
import UIKit
import CryptoKit
import Security
import LocalAuthentication
import DeviceCheck

enum ControlError: Error { case rejected }

private func record(_ name: String) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword,
     kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "") + ".banking.v1",
     kSecAttrAccount as String: name,
     kSecAttrSynchronizable as String: false]
}

private func read(_ name: String) throws -> Data? {
    var q = record(name)
    q[kSecReturnData as String] = true
    var item: CFTypeRef?
    let code = SecItemCopyMatching(q as CFDictionary, &item)
    if code == errSecItemNotFound { return nil }
    guard code == errSecSuccess, let data = item as? Data else { throw ControlError.rejected }
    return data
}

private func put(_ name: String, _ value: Data, replace: Bool) throws {
    guard value.count <= 65536 else { throw ControlError.rejected }
    let q = record(name)
    var item = q
    item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    item[kSecValueData as String] = value
    var code = SecItemAdd(item as CFDictionary, nil)
    if replace && code == errSecDuplicateItem {
        code = SecItemUpdate(q as CFDictionary, [kSecValueData as String: value] as CFDictionary)
    }
    guard code == errSecSuccess else { throw ControlError.rejected }
}

public final class FlutterBankingSecurityPlugin: NSObject, FlutterPlugin {
    private let work = DispatchQueue(label: "fbs.secure.operations")
    private let shield = UIView()
    private weak var window: UIWindow?
    private var requests = [String: BankRequest]()
    private var inactive = false
    private var approvalInProgress = false

    public static func register(with registrar: FlutterPluginRegistrar) {
        let plugin = FlutterBankingSecurityPlugin()
        registrar.addMethodCallDelegate(plugin, channel: FlutterMethodChannel(
            name: "banking/controls/v1", binaryMessenger: registrar.messenger()))
    }

    @objc private func update(_ note: Notification) {
        if note.name == UIApplication.willResignActiveNotification { inactive = true }
        if note.name == UIApplication.didBecomeActiveNotification { inactive = false }
        guard let w = window else { return }
        if inactive || w.screen.isCaptured || UIApplication.shared.applicationState != .active {
            shield.frame = w.bounds
            shield.backgroundColor = .black
            shield.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            w.addSubview(shield)
        } else { shield.removeFromSuperview() }
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let args = call.arguments as? [String: Any] ?? [:]
        let id = args["id"] as? String ?? ""
        let bytes = (args["value"] as? FlutterStandardTypedData)?.data
        let failure = FlutterError(code: "controls_failed", message: "Native security operation failed", details: nil)
        let service = DCAppAttestService.shared
        if ["attestKey", "attest", "assert"].contains(call.method) && !service.isSupported {
            result(FlutterError(code: "attest_unavailable", message: "App Attest requires a supported device.", details: nil))
            return
        }
        switch call.method {
        case "protect":
            guard let w = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
                .filter({ $0.activationState == .foregroundActive })
                .flatMap({ $0.windows }).first(where: { $0.isKeyWindow }) else { result(failure); return }
            window = w
            NotificationCenter.default.removeObserver(self)
            for n in [UIApplication.willResignActiveNotification, UIApplication.didBecomeActiveNotification,
                      UIScreen.capturedDidChangeNotification] {
                NotificationCenter.default.addObserver(self, selector: #selector(update(_:)), name: n, object: nil)
            }
            update(Notification(name: UIScreen.capturedDidChangeNotification))
            result(nil)
        case "risk":
            #if targetEnvironment(simulator)
            let simulator = true
            #else
            let simulator = false
            #endif
            let artifacts = ["/Applications/Cydia.app", "/var/jb", "/bin/bash"]
            result(["simulator": simulator, "appAttest": service.isSupported,
                    "captured": UIScreen.main.isCaptured, "enclave": SecureEnclave.isAvailable,
                    "system": UIDevice.current.systemVersion,
                    "jailbreakArtifact": !simulator && artifacts.contains { FileManager.default.fileExists(atPath: $0) },
                    "deviceSecure": LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)])
        case "cancel":
            requests[id]?.cancel()
            result(nil)
        case "send":
            guard !id.isEmpty, requests[id] == nil, let task = BankRequest(args, finish: { [weak self] response in
                self?.requests.removeValue(forKey: id)
                result(response)
            }) else { result(failure); return }
            requests[id] = task
            task.start()
        case "attestKey":
            guard service.isSupported else { result(failure); return }
            service.generateKey { key, _ in DispatchQueue.main.async {
                if let key = key { result(key) } else { result(failure) }
            }}
        case "attest", "assert":
            guard service.isSupported, !id.isEmpty, let data = bytes, !data.isEmpty else { result(failure); return }
            let hash = Data(SHA256.hash(data: data))
            let done: (Data?, Error?) -> Void = { value, _ in DispatchQueue.main.async {
                if let data = value { result(FlutterStandardTypedData(bytes: data)) } else { result(failure) }
            }}
            if call.method == "attest" { service.attestKey(id, clientDataHash: hash, completionHandler: done) }
            else { service.generateAssertion(id, clientDataHash: hash, completionHandler: done) }
        case "read", "write", "delete", "createApproval", "approve", "removeApproval":
            guard id.count == 64, id.allSatisfy({ $0.isHexDigit }) else { result(failure); return }
            let key = "approval." + id
            let approving = call.method == "approve"
            if approving {
                guard UIApplication.shared.applicationState == .active, !approvalInProgress else {
                    result(FlutterError(code: "approval_unavailable", message: "A foreground approval is required.", details: nil))
                    return
                }
                approvalInProgress = true
            }
            let complete: FlutterResult = { [weak self] value in
                if approving { self?.approvalInProgress = false }
                result(value)
            }
            work.async {
                do {
                    var output: Data?
                    switch call.method {
                    case "read": output = try read(id)
                    case "write":
                        guard let data = bytes else { throw ControlError.rejected }
                        try put(id, data, replace: true)
                    case "delete", "removeApproval":
                        let status = SecItemDelete(record(call.method == "delete" ? id : key) as CFDictionary)
                        guard status == errSecSuccess || status == errSecItemNotFound else { throw ControlError.rejected }
                    case "createApproval":
                        guard SecureEnclave.isAvailable, let access = SecAccessControlCreateWithFlags(nil,
                            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)
                            else { throw ControlError.rejected }
                        let signing = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
                        try put(key, signing.dataRepresentation, replace: false)
                        output = signing.publicKey.x963Representation
                    default:
                        guard let data = bytes, !data.isEmpty, let stored = try read(key) else { throw ControlError.rejected }
                        let context = LAContext()
                        context.localizedReason = "Approve bank operation"
                        defer { context.invalidate() }
                        let signing = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: stored,
                            authenticationContext: context)
                        output = try signing.signature(for: data).derRepresentation
                    }
                    let response = output.map { FlutterStandardTypedData(bytes: $0) }
                    DispatchQueue.main.async { complete(response) }
                } catch { DispatchQueue.main.async { complete(failure) } }
            }
        default: result(FlutterMethodNotImplemented)
        }
    }
}
