import Foundation
import UIKit
import LocalAuthentication

struct Posture: Codable {
    let osVersion: String
    let minimumSupportedOS: String
    let mdmManagedConfigPresent: Bool
    let passcodeEnabled: Bool
}

struct PostureFinding: Codable {
    let severity: String
    let code: String
    let title: String
    let detail: String
}

/// Limited iOS posture. Apple does not expose supervision or deep device state to third-party apps.
enum DevicePosture {
    static let minimumSupportedOS = "16.0"

    static func collect() -> (Posture, [PostureFinding]) {
        let os = UIDevice.current.systemVersion
        // Managed app configuration, when an MDM sends it, is exposed through UserDefaults under this key.
        // Absence does not prove the device is unmanaged because MDM can omit app config.
        let managed = UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed") != nil
        let context = LAContext()
        var error: NSError?
        let passcode = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
        let posture = Posture(osVersion: os, minimumSupportedOS: minimumSupportedOS, mdmManagedConfigPresent: managed, passcodeEnabled: passcode)
        var findings: [PostureFinding] = []
        if compareVersion(os, minimumSupportedOS) < 0 {
            findings.append(PostureFinding(severity: "high", code: "IOS_OS_BELOW_BASELINE", title: "iOS is below the Hold baseline", detail: "This device runs iOS \(os). Hold supports iOS \(minimumSupportedOS) or newer. Update the device."))
        }
        if !passcode {
            findings.append(PostureFinding(severity: "high", code: "IOS_NO_PASSCODE", title: "No passcode or biometric lock", detail: "Set a passcode or Face ID/Touch ID so a lost phone cannot be opened."))
        }
        return (posture, findings)
    }

    static func compareVersion(_ a: String, _ b: String) -> Int {
        let pa = a.split(separator: ".").map { Int($0) ?? 0 }
        let pb = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : 0
            let y = i < pb.count ? pb[i] : 0
            if x != y { return x < y ? -1 : 1 }
        }
        return 0
    }
}
