package online.eagleeye.holdagent

import android.app.admin.DevicePolicyManager
import android.app.AppOpsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings

class DeviceInspector(private val context: Context) {
    private val pm: PackageManager = context.packageManager

    fun collectDeviceInfo(): DeviceInfo {
        val cr = context.contentResolver
        val devMode = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0
        val unknown = try { pm.canRequestPackageInstalls() } catch (e: Exception) { false }
        return DeviceInfo(
            osRelease = Build.VERSION.RELEASE ?: "",
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH ?: "",
            developerMode = devMode,
            unknownSources = unknown
        )
    }

    private fun hasOverlay(uid: Int, pkg: String): Boolean {
        return try {
            val ops = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg)
            } else {
                @Suppress("DEPRECATION")
                val legacyMode = ops.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg)
                legacyMode
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (e: Exception) { false }
    }

    private fun installerOf(pkg: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                val legacyInstaller = pm.getInstallerPackageName(pkg)
                legacyInstaller
            }
        } catch (e: Exception) { null }
    }

    fun collectApps(): List<AppInfo> {
        val enabledAcc = Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
        val accEntries = enabledAcc.split(':').map { it.trim() }.filter { it.isNotEmpty() }
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admins = try { dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet<String>() } catch (e: Exception) { emptySet<String>() }
        val out = ArrayList<AppInfo>()
        val packages = try {
            @Suppress("DEPRECATION")
            val installed = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA)
            installed
        } catch (e: Exception) { emptyList() }
        for (p in packages) {
            val ai = p.applicationInfo ?: continue
            if (ai.packageName == context.packageName) continue
            val perms = p.requestedPermissions?.toSet() ?: emptySet()
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val accessibility = accEntries.any { it.startsWith(p.packageName + "/") }
            val overlay = hasOverlay(ai.uid, p.packageName)
            val sms = perms.contains("android.permission.RECEIVE_SMS") || perms.contains("android.permission.READ_SMS") || perms.contains("android.permission.SEND_SMS")
            val installer = installerOf(p.packageName)
            val sideloaded = !isSystem && !RiskRules.isTrustedInstaller(installer)
            out.add(AppInfo(packageName = p.packageName, label = pm.getApplicationLabel(ai).toString(),
                isSystem = isSystem, installer = installer ?: "", sideloaded = sideloaded,
                accessibility = accessibility, overlay = overlay, sms = sms,
                deviceAdmin = admins.contains(p.packageName), permissions = perms))
        }
        return out
    }
}
