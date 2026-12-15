package online.eagleeye.holdagent

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.RestrictionsManager
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

class MainActivity : Activity() {
    private lateinit var serverInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var statusView: TextView
    private var lastReport: JSONObject? = null
    private val prefs by lazy { getSharedPreferences("hold_agent", Context.MODE_PRIVATE) }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(36), dp(20), dp(32))
            setBackgroundColor(Color.rgb(11, 18, 32))
        }
        val title = TextView(this).apply {
            text = "HOLD AGENT"
            textSize = 24f
            setTextColor(Color.rgb(255, 255, 255))
            setPadding(0, 0, 0, dp(6))
        }
        val sub = TextView(this).apply {
            text = if (BuildConfig.HAS_SMS_MODULE) "Device check + optional SMS module" else "Device check (no SMS permissions)"
            textSize = 13f
            setTextColor(Color.rgb(155, 174, 204))
            setPadding(0, 0, 0, dp(16))
        }
        root.addView(title); root.addView(sub)

        fun label(t: String) = TextView(this).apply {
            text = t; textSize = 12f; setTextColor(Color.rgb(155, 174, 204)); setPadding(0, dp(10), 0, dp(4))
        }
        serverInput = EditText(this).apply {
            hint = "https://hold.example.com"; inputType = InputType.TYPE_TEXT_VARIATION_URI
            setTextColor(Color.WHITE); setHintTextColor(Color.rgb(100, 118, 148))
        }
        tokenInput = EditText(this).apply {
            hint = "One-time enrollment token"; inputType = InputType.TYPE_CLASS_TEXT
            setTextColor(Color.WHITE); setHintTextColor(Color.rgb(100, 118, 148))
        }
        root.addView(label("PLATFORM URL")); root.addView(serverInput)
        root.addView(label("ENROLLMENT TOKEN")); root.addView(tokenInput)

        fun button(text: String, onClick: () -> Unit) = Button(this).apply {
            this.text = text
            setTextColor(Color.BLACK)
            setBackgroundColor(Color.rgb(30, 136, 255))
            setOnClickListener { onClick() }
        }
        root.addView(button("Enroll this device") { enroll() })
        root.addView(button("Run device scan") { runScan() })
        root.addView(button("Send report") { sendReport() })
        if (BuildConfig.HAS_SMS_MODULE) {
            root.addView(button("Check SMS inbox (optional)") { checkSms() })
        }
        statusView = TextView(this).apply {
            text = "Not enrolled."
            textSize = 14f
            setTextColor(Color.rgb(220, 231, 247))
            setPadding(0, dp(16), 0, 0)
        }
        root.addView(statusView)

        val scroll = ScrollView(this).apply { addView(root) }
        setContentView(scroll)
        prefs.getString("server_url", "")?.let { if (it.isNotBlank()) serverInput.setText(it) }
        loadManagedRestrictions()
    }

    private fun loadManagedRestrictions() {
        try {
            val rm = getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager
            val b = rm.applicationRestrictions
            val url = b.getString("server_url")
            val tok = b.getString("enrollment_token")
            if (!url.isNullOrBlank()) serverInput.setText(url)
            if (!tok.isNullOrBlank()) tokenInput.setText(tok)
        } catch (e: Exception) { /* not managed */ }
    }

    private fun status(text: String) { runOnUiThread { statusView.text = text } }

    private fun deviceId(): String {
        var id = SecureStore.get(this, "device_id")
        if (id.isNullOrBlank()) {
            id = UUID.randomUUID().toString()
            SecureStore.put(this, "device_id", id)
        }
        return id
    }

    private fun enroll() {
        val url = serverInput.text.toString().trim()
        val token = tokenInput.text.toString().trim()
        if (url.isBlank() || token.isBlank()) { status("Enter the server URL and enrollment token."); return }
        prefs.edit().putString("server_url", url).apply()
        status("Enrolling…")
        Thread {
            try {
                val r = ApiClient.enroll(url, token, deviceId(), Build.MODEL ?: "Android device",
                    "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})", BuildConfig.VERSION_NAME)
                val dt = r.optString("device_token")
                if (dt.isBlank()) throw ApiException("Server did not return a device token.")
                SecureStore.put(this, "device_token", dt)
                SecureStore.put(this, "policy", r.optJSONObject("policy")?.toString() ?: "{}")
                status("Enrolled as ${r.optString("device_id")}. Policy saved.")
                tokenInput.setText("")
            } catch (e: Exception) { status("Enroll failed: ${e.message}") }
        }.start()
    }

    private fun runScan() {
        status("Scanning device…")
        Thread {
            try {
                val inspector = DeviceInspector(this)
                val device = inspector.collectDeviceInfo()
                val policy = SecureStore.get(this, "policy")?.let { AgentPolicy.fromServer(JSONObject(it), 1) } ?: AgentPolicy()
                val findings = ArrayList<Finding>()
                var appCount = 0
                if (policy.checkInstalledApps) {
                    val apps = inspector.collectApps()
                    appCount = apps.size
                    findings.addAll(RiskRules.evaluate(apps, device))
                }
                if (BuildConfig.HAS_SMS_MODULE && checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED) {
                    findings.addAll(smsFindings())
                }
                val report = JSONObject()
                    .put("report_id", UUID.randomUUID().toString())
                    .put("agent_version", BuildConfig.VERSION_NAME)
                    .put("os_version", "${device.osRelease} (API ${device.sdkInt})")
                    .put("device_info", JSONObject().put("security_patch", device.securityPatch)
                        .put("developer_mode", device.developerMode).put("unknown_sources", device.unknownSources))
                    .put("apps_scanned", appCount)
                    .put("policy_version", policy.version)
                val arr = JSONArray()
                for (f in findings) arr.put(JSONObject().put("severity", f.severity).put("code", f.code)
                    .put("title", f.title).put("detail", f.detail))
                report.put("findings", arr)
                lastReport = report
                status("Scan done. $appCount apps checked. ${findings.size} findings. Tap Send report.")
            } catch (e: Exception) { status("Scan failed: ${e.message}") }
        }.start()
    }

    private fun sendReport() {
        val url = serverInput.text.toString().trim()
        val dt = SecureStore.get(this, "device_token")
        if (dt.isNullOrBlank()) { status("Enroll this device first."); return }
        val report = lastReport
        if (report == null) { status("Run a device scan first."); return }
        status("Sending report…")
        Thread {
            try {
                val r = ApiClient.uploadReport(url, dt, report)
                status("Report sent. Risk score ${r.optInt("risk_score")}. Alerts created: ${r.optInt("alerts_created")}.")
            } catch (e: Exception) { status("Send failed: ${e.message}") }
        }.start()
    }

    private fun checkSms() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 42)
        }
        if (checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS), 41)
            status("Allow SMS permission, then tap again.")
            return
        }
        status("Checking recent SMS…")
        Thread {
            val fs = smsFindings()
            status(if (fs.isEmpty()) "No scam words in recent SMS." else "Found ${fs.size} risky SMS. Run a scan to include them.")
        }.start()
    }

    private fun smsFindings(): List<Finding> {
        if (!BuildConfig.HAS_SMS_MODULE) return emptyList()
        val out = ArrayList<Finding>()
        try {
            val cursor = contentResolver.query(Uri.parse("content://sms/inbox"), arrayOf("body"),
                null, null, "date DESC")
            cursor?.use {
                var n = 0
                while (it.moveToNext() && n < 30) {
                    n++
                    val body = it.getString(0) ?: ""
                    val v = SmsRules.analyze(body)
                    if (v.level != "OK") out.add(Finding(if (v.level == "HOLD") "high" else "medium", "SMS_${v.level}", "SMS check: ${v.level}", v.reason))
                }
            }
        } catch (e: Exception) { /* no permission or provider blocked */ }
        return out.take(20)
    }
}
