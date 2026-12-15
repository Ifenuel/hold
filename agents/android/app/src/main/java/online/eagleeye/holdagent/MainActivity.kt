package online.eagleeye.holdagent

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.RestrictionsManager
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

class MainActivity : Activity() {
    private data class Palette(
        val bg: Int, val panel: Int, val line: Int, val text: Int, val muted: Int,
        val hint: Int, val blue: Int, val blue2: Int, val danger: Int, val detail: String
    )

    private lateinit var pal: Palette
    private lateinit var serverInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var enrollBtn: Button
    private lateinit var enrollStatus: TextView
    private lateinit var scanBtn: Button
    private lateinit var scanStatus: TextView
    private lateinit var sendBtn: Button
    private lateinit var sendStatus: TextView
    private var smsBtn: Button? = null
    private var smsStatus: TextView? = null
    private var lastReport: JSONObject? = null
    private val prefs by lazy { getSharedPreferences("hold_agent", Context.MODE_PRIVATE) }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun pickPalette(): Palette {
        val night = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        return if (night) Palette(
            bg = Color.parseColor("#0B0E14"), panel = Color.parseColor("#121722"),
            line = Color.parseColor("#273042"), text = Color.parseColor("#F3F5F9"),
            muted = Color.parseColor("#B1BAC9"), hint = Color.parseColor("#98A2B4"),
            blue = Color.parseColor("#2442F5"), blue2 = Color.parseColor("#1731CC"),
            danger = Color.parseColor("#FF9A90"), detail = "dark"
        ) else Palette(
            bg = Color.parseColor("#F7F5EF"), panel = Color.parseColor("#FFFFFF"),
            line = Color.parseColor("#C9C4B6"), text = Color.parseColor("#101217"),
            muted = Color.parseColor("#565B66"), hint = Color.parseColor("#666C78"),
            blue = Color.parseColor("#1B2DFF"), blue2 = Color.parseColor("#0D1BC2"),
            danger = Color.parseColor("#B42318"), detail = "light"
        )
    }

    private fun rounded(fill: Int, stroke: Int = 0, radiusDp: Int = 12, strokeDp: Int = 1): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(radiusDp).toFloat()
            setColor(fill)
            if (stroke != 0) setStroke(dp(strokeDp), stroke)
        }
    }

    private fun ripple(fill: Int, stroke: Int = 0, radiusDp: Int = 12): RippleDrawable {
        val content = rounded(fill, stroke, radiusDp)
        val mask = rounded(Color.WHITE, 0, radiusDp)
        return RippleDrawable(ColorStateList.valueOf(Color.argb(46, 255, 255, 255)), content, mask)
    }

    private fun fieldLabel(t: String, target: View): TextView = TextView(this).apply {
        text = t
        textSize = 13f
        setTextColor(pal.text)
        labelFor = target.id
        setPadding(0, dp(12), 0, dp(5))
    }

    private fun input(hint: String, uri: Boolean = false): EditText = EditText(this).apply {
        id = View.generateViewId()
        this.hint = hint
        inputType = if (uri) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI else InputType.TYPE_CLASS_TEXT
        setSingleLine(true)
        textSize = 15f
        setTextColor(pal.text)
        setHintTextColor(pal.hint)
        background = rounded(pal.panel, pal.line, 10)
        setPadding(dp(13), dp(12), dp(13), dp(12))
        minHeight = dp(48)
        includeFontPadding = false
    }

    private fun actionButton(text: String, primary: Boolean): Button = Button(this).apply {
        isAllCaps = false
        textSize = 15f
        minHeight = dp(48)
        minimumHeight = dp(48)
        stateListAnimator = null
        setTextColor(if (primary) Color.WHITE else pal.text)
        background = if (primary) ripple(pal.blue, 0, 10) else ripple(pal.panel, pal.line, 10)
        setPadding(dp(14), dp(10), dp(14), dp(10))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(12)
        }
    }

    private fun statusLine(): TextView = TextView(this).apply {
        textSize = 13.5f
        setTextColor(pal.text)
        setPadding(dp(2), dp(6), dp(2), 0)
        visibility = View.GONE
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }

    private fun card(title: String): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(pal.panel, pal.line, 14)
        setPadding(dp(16), dp(16), dp(16), dp(16))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            bottomMargin = dp(12)
        }
        addView(TextView(this@MainActivity).apply {
            text = title
            textSize = 17f
            setTextColor(pal.text)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setPadding(0, 0, 0, dp(2))
        })
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pal = pickPalette()
        window.statusBarColor = pal.bg
        window.navigationBarColor = pal.bg
        if (Build.VERSION.SDK_INT >= 23) {
            val light = pal.detail == "light"
            window.decorView.systemUiVisibility = if (light) View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR else 0
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(28), dp(18), dp(32))
            setBackgroundColor(pal.bg)
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        val mark = TextView(this).apply {
            text = "H"
            textSize = 17f
            setTextColor(Color.WHITE)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            gravity = android.view.Gravity.CENTER
            background = rounded(pal.blue, 0, 9)
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36)).apply { rightMargin = dp(10) }
        }
        val titles = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        titles.addView(TextView(this).apply {
            text = "Hold"
            textSize = 22f
            setTextColor(pal.text)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
        })
        titles.addView(TextView(this).apply {
            text = if (BuildConfig.HAS_SMS_MODULE) "Device agent · optional SMS module" else "Device agent · no SMS permissions"
            textSize = 13f
            setTextColor(pal.muted)
        })
        header.addView(mark); header.addView(titles)
        root.addView(header)

        root.addView(TextView(this).apply {
            text = "Enroll this device with your organization, scan it, and send the report to your Hold Platform."
            textSize = 14f
            setTextColor(pal.muted)
            setPadding(0, dp(14), 0, dp(14))
        })

        val connection = card("Connection")
        serverInput = input("https://hold.example.com", uri = true)
        tokenInput = input("One-time enrollment token")
        connection.addView(fieldLabel("Platform URL", serverInput))
        connection.addView(serverInput)
        connection.addView(fieldLabel("Enrollment token", tokenInput))
        connection.addView(tokenInput)
        enrollBtn = actionButton("Enroll this device", true)
        connection.addView(enrollBtn)
        enrollStatus = statusLine()
        connection.addView(enrollStatus)
        root.addView(connection)

        val checks = card("Device checks")
        scanBtn = actionButton("Run device scan", true)
        checks.addView(scanBtn)
        scanStatus = statusLine()
        checks.addView(scanStatus)
        sendBtn = actionButton("Send report", false)
        checks.addView(sendBtn)
        sendStatus = statusLine()
        checks.addView(sendStatus)
        if (BuildConfig.HAS_SMS_MODULE) {
            val b = actionButton("Check SMS inbox (optional)", false)
            checks.addView(b)
            val s = statusLine()
            checks.addView(s)
            smsBtn = b; smsStatus = s
            b.setOnClickListener { checkSms() }
        }
        root.addView(checks)

        root.addView(TextView(this).apply {
            text = "Reports go only to your platform URL over HTTPS. SMS is checked only when you allow it."
            textSize = 12.5f
            setTextColor(pal.muted)
            setPadding(dp(2), dp(4), dp(2), 0)
        })

        enrollBtn.setOnClickListener { enroll() }
        scanBtn.setOnClickListener { runScan() }
        sendBtn.setOnClickListener { sendReport() }

        val scroll = ScrollView(this).apply {
            setBackgroundColor(pal.bg)
            isFillViewport = true
            addView(root)
        }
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

    private fun setStatus(view: TextView, text: String, error: Boolean = false) {
        runOnUiThread {
            view.text = text
            view.setTextColor(if (error) pal.danger else pal.text)
            view.visibility = View.VISIBLE
        }
    }

    private fun setBusy(btn: Button, busy: Boolean, busyText: String, idleText: String) {
        runOnUiThread {
            btn.isEnabled = !busy
            btn.text = if (busy) busyText else idleText
            btn.alpha = if (busy) 0.65f else 1f
        }
    }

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
        if (url.isBlank() || token.isBlank()) {
            setStatus(enrollStatus, "Enter the platform URL and enrollment token.", true)
            return
        }
        prefs.edit().putString("server_url", url).apply()
        setBusy(enrollBtn, true, "Enrolling…", "Enroll this device")
        setStatus(enrollStatus, "Enrolling this device…")
        Thread {
            try {
                val r = ApiClient.enroll(url, token, deviceId(), Build.MODEL ?: "Android device",
                    "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})", BuildConfig.VERSION_NAME)
                val dt = r.optString("device_token")
                if (dt.isBlank()) throw ApiException("Server did not return a device token.")
                SecureStore.put(this, "device_token", dt)
                SecureStore.put(this, "policy", r.optJSONObject("policy")?.toString() ?: "{}")
                setStatus(enrollStatus, "Enrolled as ${r.optString("device_id")}. Policy saved.")
                runOnUiThread { tokenInput.setText("") }
            } catch (e: Exception) {
                setStatus(enrollStatus, "Enroll failed: ${e.message}", true)
            } finally {
                setBusy(enrollBtn, false, "Enrolling…", "Enroll this device")
            }
        }.start()
    }

    private fun runScan() {
        setBusy(scanBtn, true, "Scanning…", "Run device scan")
        setStatus(scanStatus, "Scanning this device…")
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
                setStatus(scanStatus, "Scan done. $appCount apps checked. ${findings.size} findings. Now send the report.")
            } catch (e: Exception) {
                setStatus(scanStatus, "Scan failed: ${e.message}", true)
            } finally {
                setBusy(scanBtn, false, "Scanning…", "Run device scan")
            }
        }.start()
    }

    private fun sendReport() {
        val url = serverInput.text.toString().trim()
        val dt = SecureStore.get(this, "device_token")
        if (dt.isNullOrBlank()) { setStatus(sendStatus, "Enroll this device first.", true); return }
        val report = lastReport
        if (report == null) { setStatus(sendStatus, "Run a device scan first.", true); return }
        setBusy(sendBtn, true, "Sending…", "Send report")
        setStatus(sendStatus, "Sending report…")
        Thread {
            try {
                val r = ApiClient.uploadReport(url, dt, report)
                setStatus(sendStatus, "Report sent. Risk score ${r.optInt("risk_score")}. Alerts created: ${r.optInt("alerts_created")}.")
            } catch (e: Exception) {
                setStatus(sendStatus, "Send failed: ${e.message}", true)
            } finally {
                setBusy(sendBtn, false, "Sending…", "Send report")
            }
        }.start()
    }

    private fun checkSms() {
        val s = smsStatus ?: return
        val b = smsBtn ?: return
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 42)
        }
        if (checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS), 41)
            setStatus(s, "Allow SMS permission, then tap again.", true)
            return
        }
        setBusy(b, true, "Checking…", "Check SMS inbox (optional)")
        setStatus(s, "Checking recent SMS…")
        Thread {
            val fs = smsFindings()
            setStatus(s, if (fs.isEmpty()) "No scam words found in recent SMS." else "Found ${fs.size} risky SMS. Run a device scan to include them.")
            setBusy(b, false, "Checking…", "Check SMS inbox (optional)")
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
