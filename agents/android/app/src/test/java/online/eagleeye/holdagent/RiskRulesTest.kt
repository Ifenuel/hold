package online.eagleeye.holdagent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class RiskRulesTest {
    private val today = LocalDate.parse("2026-12-15")

    @Test fun cleanDeviceHasNoFindings() {
        val out = RiskRules.evaluate(listOf(AppInfo("com.example.notes", "Notes", installer = "com.android.vending")),
            DeviceInfo("14", 34, "2026-11-01", false, false), today)
        assertTrue(out.isEmpty())
    }

    @Test fun accessibilityOverlaySmsIsCritical() {
        val app = AppInfo("com.bad.app", "Bad App", sideloaded = true, accessibility = true, overlay = true, sms = true)
        val out = RiskRules.evaluate(listOf(app), DeviceInfo("13", 33, "2026-11-01", false, false), today)
        assertTrue(out.any { it.code == "RISK_ACCESSIBILITY_OVERLAY_SMS" && it.severity == "critical" })
        assertTrue(out.any { it.code == "RISK_SIDELOADED" })
    }

    @Test fun deviceAdminFlagged() {
        val out = RiskRules.evaluate(listOf(AppInfo("com.admin", "Admin", deviceAdmin = true)),
            DeviceInfo("14", 34, "2026-11-01"), today)
        assertTrue(out.any { it.code == "RISK_DEVICE_ADMIN" && it.severity == "high" })
    }

    @Test fun oldPatchAndDeveloperModeFlagged() {
        val out = RiskRules.evaluate(emptyList(), DeviceInfo("9", 28, "2024-01-05", developerMode = true, unknownSources = true), today)
        val codes = out.map { it.code }
        assertTrue(codes.containsAll(listOf("PATCH_VERY_OLD", "DEV_DEVELOPER_MODE", "DEV_UNKNOWN_SOURCES", "DEVELOPER_OLD_ANDROID")))
        assertEquals("high", out.first { it.code == "PATCH_VERY_OLD" }.severity)
    }

    @Test fun missingPatchIsFlagged() {
        val out = RiskRules.evaluate(emptyList(), DeviceInfo("14", 34, ""), today)
        assertTrue(out.any { it.code == "PATCH_MISSING" && it.severity == "medium" })
    }
}
