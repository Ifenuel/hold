package online.eagleeye.holdagent

data class SmsVerdict(val level: String, val reason: String)

object SmsRules {
    fun analyze(text: String): SmsVerdict {
        val t = text.lowercase()
        val legitOtp = (t.contains("do not share") || t.contains("never share")) && t.contains("code")
        if (!legitOtp) {
            if ((t.contains("otp") || t.contains("one time") || t.contains("verification code")) &&
                (t.contains("send") || t.contains("share") || t.contains("tell") || t.contains("give"))) {
                return SmsVerdict("HOLD", "Asks for a code or PIN")
            }
            if (t.contains("pin") || t.contains("card number") || t.contains("cvv") || t.contains("password")) {
                return SmsVerdict("HOLD", "Asks for card, PIN or password details")
            }
            if (t.contains("anydesk") || t.contains("teamviewer") || t.contains("remote") || t.contains("screen share")) {
                return SmsVerdict("HOLD", "Asks for remote access to the phone")
            }
            if (t.contains("safe account") || t.contains("transfer to") || t.contains("gift card") || t.contains("bitcoin") || t.contains("crypto") || t.contains("processing fee") || t.contains("prize")) {
                return SmsVerdict("HOLD", "Asks for a transfer or payment")
            }
        }
        if (t.contains("bit.ly") || t.contains("tinyurl") || t.contains("t.me/") || t.contains("call back") || t.contains("click here")) {
            return SmsVerdict("CHECK", "Short link or call-back request")
        }
        return SmsVerdict("OK", "No scam words found")
    }
}
