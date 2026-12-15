import Foundation
import SwiftUI
import UIKit

@MainActor
final class AgentModel: ObservableObject {
    @Published var serverURL: String = UserDefaults.standard.string(forKey: "hold_server_url") ?? ""
    @Published var enrollmentToken: String = ""
    @Published var status: String = "Not enrolled."
    @Published var posture: Posture?
    @Published var findings: [PostureFinding] = []
    @Published var messageText: String = ""
    @Published var verdict: Verdict?

    private var deviceToken: String? = KeychainStore.read(key: "device_token")

    private var deviceID: String {
        if let id = KeychainStore.read(key: "device_id") { return id }
        let id = UUID().uuidString
        KeychainStore.save(key: "device_id", value: id)
        return id
    }

    var isEnrolled: Bool { deviceToken != nil }

    func enroll() async {
        let url = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let client = APIClient(serverURL: url) else { status = "Server URL must start with https://"; return }
        let token = enrollmentToken.trimmingCharacters(in: .whitespacesAndNewlines)
        if token.isEmpty { status = "Enter the enrollment token."; return }
        status = "Enrolling..."
        do {
            let r = try await client.enroll(token: token, deviceId: deviceID,
                name: UIDevice.current.name, osVersion: UIDevice.current.systemVersion)
            KeychainStore.save(key: "device_token", value: r.device_token)
            UserDefaults.standard.set(url, forKey: "hold_server_url")
            deviceToken = r.device_token
            enrollmentToken = ""
            status = "Enrolled as \(r.device_id)."
        } catch {
            status = "Enroll failed: \(error.localizedDescription)"
        }
    }

    func scanPosture() {
        let result = DevicePosture.collect()
        posture = result.0
        findings = result.1
        status = findings.isEmpty ? "Posture check done. No findings." : "Posture check done. \(findings.count) findings."
    }

    func sendReport() async {
        guard let token = deviceToken else { status = "Enroll this device first."; return }
        guard let client = APIClient(serverURL: serverURL) else { status = "Enroll first so the server URL is saved."; return }
        if posture == nil { scanPosture() }
        guard let p = posture else { return }
        let report: [String: Any] = [
            "report_id": UUID().uuidString,
            "agent_version": "1.0.0",
            "os_version": "iOS " + p.osVersion,
            "policy_version": 1,
            "device_info": ["os_version": p.osVersion, "mdm_managed_config_present": p.mdmManagedConfigPresent, "passcode_enabled": p.passcodeEnabled, "scan_mode": "limited-ios-no-deep-scanning"],
            "apps_scanned": 0,
            "findings": findings.map { ["severity": $0.severity, "code": $0.code, "title": $0.title, "detail": $0.detail] },
            "engines": [["name": "ios_posture", "status": "limited"]]
        ]
        status = "Sending report..."
        do {
            let r = try await client.upload(token: token, report: report)
            status = "Report sent. Risk score \(r.risk_score). Alerts created: \(r.alerts_created)."
        } catch {
            status = "Send failed: \(error.localizedDescription)"
        }
    }

    func checkMessage() {
        let text = messageText.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty { verdict = nil; status = "Paste a link or message first."; return }
        if text.lowercased().hasPrefix("http://") || text.lowercased().hasPrefix("https://") {
            verdict = HoldRules.classifyLink(text)
        } else {
            verdict = HoldRules.classifyMessage(text)
        }
    }
}
