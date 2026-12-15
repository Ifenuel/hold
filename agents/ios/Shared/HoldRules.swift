import Foundation

enum RiskLevel: String, Codable {
    case ok, check, hold
}

struct Verdict: Codable, Equatable {
    let level: RiskLevel
    let reason: String
}

/// Local rules only. No message history or content is stored or sent.
enum HoldRules {
    private static let shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "t.me"]
    private static let riskyTLDs = [".zip", ".mov", ".top", ".xyz", ".click", ".link", ".live", ".gq", ".tk", ".ml", ".cf"]

    static func classifyMessage(_ text: String) -> Verdict {
        let t = text.lowercased()
        let legitOTP = (t.contains("do not share") || t.contains("never share")) && t.contains("code")
        if !legitOTP {
            if (t.contains("otp") || t.contains("one time") || t.contains("verification code")) &&
                (t.contains("send") || t.contains("share") || t.contains("tell") || t.contains("give")) {
                return Verdict(level: .hold, reason: "Asks for a code or PIN")
            }
            if t.contains("pin") || t.contains("card number") || t.contains("cvv") || t.contains("password") {
                return Verdict(level: .hold, reason: "Asks for card, PIN or password details")
            }
            if t.contains("anydesk") || t.contains("teamviewer") || t.contains("screen share") || t.contains("remote access") {
                return Verdict(level: .hold, reason: "Asks for remote access to the phone")
            }
            if t.contains("safe account") || t.contains("transfer to") || t.contains("gift card") || t.contains("bitcoin") || t.contains("crypto") || t.contains("processing fee") || t.contains("prize") {
                return Verdict(level: .hold, reason: "Asks for a transfer or payment")
            }
        }
        if let url = firstURL(in: text) {
            let link = classifyLink(url)
            if link.level != .ok { return link }
        }
        if t.contains("click here") || t.contains("call back") || t.contains("act now") || t.contains("urgent") || t.contains("account will be blocked") || t.contains("suspended") {
            return Verdict(level: .check, reason: "Urgent language or a call-back request")
        }
        return Verdict(level: .ok, reason: "No scam words found")
    }

    static func firstURL(in text: String) -> String? {
        guard let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue) else { return nil }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return detector.firstMatch(in: text, options: [], range: range)?.url?.absoluteString
    }

    static func classifyLink(_ raw: String) -> Verdict {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed), let host = comps.host?.lowercased(), !host.isEmpty else {
            return Verdict(level: .check, reason: "Link cannot be read")
        }
        if comps.scheme?.lowercased() != "https" {
            return Verdict(level: .check, reason: "Link does not use HTTPS")
        }
        if host.hasPrefix("xn--") || host.contains(".xn--") {
            return Verdict(level: .hold, reason: "Punycode domain can imitate a real brand")
        }
        if isIPv4(host) || host.contains(":") {
            return Verdict(level: .hold, reason: "Link uses a raw IP address instead of a domain name")
        }
        if shorteners.contains(where: { host == $0 || host.hasSuffix("." + $0) }) {
            return Verdict(level: .check, reason: "Short link hides the real destination")
        }
        if riskyTLDs.contains(where: { host.hasSuffix($0) }) {
            return Verdict(level: .check, reason: "Domain uses a TLD often abused by scam sites")
        }
        if host.contains("@") || trimmed.contains("//") && trimmed.contains("@") {
            return Verdict(level: .hold, reason: "Link contains user-info trick")
        }
        return Verdict(level: .ok, reason: "No risky link pattern found")
    }

    private static func isIPv4(_ host: String) -> Bool {
        let parts = host.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { Int($0).map { $0 >= 0 && $0 <= 255 } ?? false }
    }
}
