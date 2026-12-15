package online.eagleeye.holdagent

import org.junit.Assert.assertEquals
import org.junit.Test

class SmsRulesTest {
    @Test fun legitimateOtpIsOk() {
        assertEquals("OK", SmsRules.analyze("Your GTBank code is 847291. Do not share this code with anyone.").level)
    }

    @Test fun asksForCodeIsHold() {
        assertEquals("HOLD", SmsRules.analyze("This is your bank. Send us the OTP you just received.").level)
    }

    @Test fun remoteAccessIsHold() {
        assertEquals("HOLD", SmsRules.analyze("Install AnyDesk and share your screen to fix your account.").level)
    }

    @Test fun shortLinkIsCheck() {
        assertEquals("CHECK", SmsRules.analyze("Your parcel is waiting. Click here: https://bit.ly/abc123").level)
    }
}
