package online.eagleeye.holdagent

import java.time.LocalDate
import java.time.temporal.ChronoUnit

data class AppInfo(
    val packageName: String,
    val label: String = "",
    val isSystem: Boolean = false,
    val installer: String = "",
    val sideloaded: Boolean = false,
    val accessibility: Boolean = false,
    val overlay: Boolean = false,
    val sms: Boolean = false,
    val deviceAdmin: Boolean = false,
    val permissions: Set<String> = emptySet()
)

data class DeviceInfo(
    val osRelease: String = "",
    val sdkInt: Int = 0,
    val securityPatch: String = "",
    val developerMode: Boolean = false,
    val unknownSources: Boolean = false
)

data class Finding(
    val severity: String,
    val code: String,
    val title: String,
    val detail: String
)

object RiskRules {
    private val STORES = setOf(
        "com.android.vending", "com.google.android.packageinstaller", "com.samsung.android.samsungapps",
        "com.amazon.venezia", "com.huawei.appmarket", "com.xiaomi.mipicks", "com.oppo.market", "com.heytap.market", "com.oneplus.appstore"
    )

    fun evaluate(apps: List<AppInfo>, device: DeviceInfo, today: LocalDate = LocalDate.now()): List<Finding> {
        val out = ArrayList<Finding>()
        fun add(sev: String, code: String, title: String, detail: String) { out.add(Finding(sev, code, title, detail)) }
        for (app in apps) {
            val name = app.label.ifBlank { app.packageName }
            if (app.accessibility && app.overlay && app.sms) {
                add("critical", "RISK_ACCESSIBILITY_OVERLAY_SMS", "App can read the screen, draw over apps and read SMS", "$name (${app.packageName}) has accessibility, screen overlay and SMS permissions together. This combination can steal codes and passwords.")
            } else {
                if (app.accessibility && app.overlay) add("high", "RISK_ACCESSIBILITY_OVERLAY", "App can read the screen and draw over apps", "$name (${app.packageName}) has accessibility and screen overlay access together.")
                if (app.accessibility && app.sms) add("high", "RISK_ACCESSIBILITY_SMS", "App can read the screen and SMS", "$name (${app.packageName}) has accessibility and SMS access together.")
            }
            if (app.deviceAdmin) add("high", "RISK_DEVICE_ADMIN", "App is a device administrator", "$name (${app.packageName}) is an active device admin. It can lock or wipe the device.")
            if (app.sideloaded) add("medium", "RISK_SIDELOADED", "App is not from a trusted store", "$name (${app.packageName}) was installed from ${app.installer.ifBlank { "an unknown source" }}.")
        }
        if (device.developerMode) add("medium", "DEV_DEVELOPER_MODE", "Developer mode is on", "USB debugging and developer options are enabled. Turn them off when not needed.")
        if (device.unknownSources) add("high", "DEV_UNKNOWN_SOURCES", "Install from unknown sources is allowed", "This device or this app can install apps from outside a trusted store.")
        if (device.sdkInt in 1..28) add("high", "DEVELOPER_OLD_ANDROID", "Android version is out of security support", "Android ${device.osRelease} (API ${device.sdkInt}) is older than Android 10.")
        val patch = device.securityPatch.trim()
        if (patch.isBlank()) {
            add("medium", "PATCH_MISSING", "Security patch level is missing", "The device did not report a security patch date.")
        } else {
            try {
                val d = LocalDate.parse(patch.take(10))
                val days = ChronoUnit.DAYS.between(d, today).coerceAtLeast(0)
                if (days > 365) add("high", "PATCH_VERY_OLD", "Security patch is over 1 year old", "Last patch: $patch ($days days ago). Update the phone now.")
                else if (days > 180) add("medium", "PATCH_OLD", "Security patch is over 6 months old", "Last patch: $patch ($days days ago). Install updates.")
            } catch (e: Exception) {
                add("medium", "PATCH_UNREADABLE", "Security patch date cannot be read", "Reported value: $patch")
            }
        }
        return out
    }

    fun isTrustedInstaller(installer: String?): Boolean = installer != null && installer in STORES
}
