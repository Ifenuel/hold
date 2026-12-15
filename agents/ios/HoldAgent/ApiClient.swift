import Foundation

struct APIError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

struct EnrollmentResponse: Codable {
    let device_id: String
    let device_token: String
}

struct UploadResult: Codable {
    let report_id: String
    let risk_score: Int
    let alerts_created: Int
}

struct APIClient {
    let baseURL: URL

    init?(serverURL: String) {
        let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), url.scheme == "https", url.host != nil else { return nil }
        self.baseURL = url
    }

    func enroll(token: String, deviceId: String, name: String, osVersion: String) async throws -> EnrollmentResponse {
        var req = URLRequest(url: baseURL.appendingPathComponent("api/v1/devices/enroll"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "token": token, "device_id": deviceId, "name": name, "platform": "ios",
            "os_version": "iOS " + osVersion, "agent_version": "1.0.0"
        ])
        return try await send(req, as: EnrollmentResponse.self)
    }

    func upload(token: String, report: [String: Any]) async throws -> UploadResult {
        var req = URLRequest(url: baseURL.appendingPathComponent("api/v1/devices/me/reports"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONSerialization.data(withJSONObject: report)
        return try await send(req, as: UploadResult.self)
    }

    private func send<T: Decodable>(_ request: URLRequest, as type: T.Type) async throws -> T {
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw APIError(message: "Server did not answer.") }
        guard (200..<300).contains(http.statusCode) else {
            let text = String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
            throw APIError(message: text)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
