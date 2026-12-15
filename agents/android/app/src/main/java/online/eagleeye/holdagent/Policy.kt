package online.eagleeye.holdagent

import org.json.JSONObject

data class AgentPolicy(
    val scanFiles: Boolean = true,
    val fileUpload: Boolean = false,
    val clamav: Boolean = true,
    val yara: Boolean = true,
    val checkInstalledApps: Boolean = true,
    val reportIntervalMinutes: Int = 60,
    val smsModule: Boolean = false,
    val allowSideload: Boolean = false,
    val blockUnknownSources: Boolean = true,
    val version: Int = 1
) {
    fun toJson(): JSONObject = JSONObject()
        .put("scan_files", scanFiles).put("file_upload", fileUpload).put("clamav", clamav)
        .put("yara", yara).put("check_installed_apps", checkInstalledApps)
        .put("report_interval_minutes", reportIntervalMinutes).put("sms_module", smsModule)
        .put("allow_sideload", allowSideload).put("block_unknown_sources", blockUnknownSources)

    companion object {
        fun fromServer(policy: JSONObject, version: Int): AgentPolicy = AgentPolicy(
            scanFiles = policy.optBoolean("scan_files", true),
            fileUpload = policy.optBoolean("file_upload", false),
            clamav = policy.optBoolean("clamav", true),
            yara = policy.optBoolean("yara", true),
            checkInstalledApps = policy.optBoolean("check_installed_apps", true),
            reportIntervalMinutes = policy.optInt("report_interval_minutes", 60),
            smsModule = policy.optBoolean("sms_module", false),
            allowSideload = policy.optBoolean("allow_sideload", false),
            blockUnknownSources = policy.optBoolean("block_unknown_sources", true),
            version = version
        )
    }
}
