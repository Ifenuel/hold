import SwiftUI

struct ContentView: View {
    @StateObject private var model = AgentModel()

    var body: some View {
        NavigationStack {
            Form {
                Section("Enrollment") {
                    TextField("Platform URL (https://...)", text: $model.serverURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    SecureField("One-time enrollment token", text: $model.enrollmentToken)
                    Button("Enroll this device") { Task { await model.enroll() } }
                    Text(model.isEnrolled ? "Device token stored in Keychain." : "Not enrolled.")
                        .font(.footnote).foregroundStyle(.secondary)
                }

                Section("Device posture (limited)") {
                    Button("Check OS and lock screen") { model.scanPosture() }
                    if let p = model.posture {
                        LabeledContent("iOS version", value: p.osVersion)
                        LabeledContent("Hold baseline", value: "iOS " + p.minimumSupportedOS)
                        LabeledContent("Passcode / biometrics", value: p.passcodeEnabled ? "On" : "Off")
                        LabeledContent("MDM config present", value: p.mdmManagedConfigPresent ? "Yes" : "Not seen")
                    }
                    ForEach(model.findings, id: \.code) { f in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(f.title).font(.headline)
                            Text(f.detail).font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                    Text("No app list, file scan, or deep device scan on iOS. MDM supervision is not exposed to third-party apps.")
                        .font(.footnote).foregroundStyle(.secondary)
                }

                Section("Report") {
                    Button("Send posture report") { Task { await model.sendReport() } }
                }

                Section("Check a link or message") {
                    TextField("Paste a link or message", text: $model.messageText, axis: .vertical)
                        .lineLimit(2...5)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Check locally") { model.checkMessage() }
                    if let v = model.verdict {
                        LabeledContent("Result", value: v.level.rawValue.uppercased())
                        Text(v.reason).font(.footnote).foregroundStyle(.secondary)
                    }
                    Text("Checks run on this phone. Message text is not uploaded. To filter unknown SMS, enable Hold Message Filter in Settings > Messages > Unknown & Spam.")
                        .font(.footnote).foregroundStyle(.secondary)
                }

                Section("Status") {
                    Text(model.status)
                }
            }
            .navigationTitle("Hold Agent")
        }
    }
}
