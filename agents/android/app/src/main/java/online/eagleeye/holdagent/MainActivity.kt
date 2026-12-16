package online.eagleeye.holdagent

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.RestrictionsManager
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

class MainActivity : Activity() {
    private val bg = Color.parseColor("#060B1A")
    private val panel = Color.parseColor("#0D1A33")
    private val panel2 = Color.parseColor("#132445")
    private val line = Color.parseColor("#1E3A6E")
    private val line2 = Color.parseColor("#2C4F94")
    private val textC = Color.parseColor("#F4F8FF")
    private val muted = Color.parseColor("#93A7C9")
    private val faint = Color.parseColor("#6C82A8")
    private val blue = Color.parseColor("#2B63FF")
    private val blueD = Color.parseColor("#1638A8")
    private val green = Color.parseColor("#27D99A")
    private val amber = Color.parseColor("#F5B942")
    private val amberBg = Color.parseColor("#3A2C12")
    private val red = Color.parseColor("#FF5A66")
    private val redBg = Color.parseColor("#3A1622")

    private lateinit var serverInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var enrollBtn: Button
    private lateinit var enrollStatus: TextView
    private lateinit var scanBtn: Button
    private lateinit var scanStatus: TextView
    private lateinit var sendBtn: Button
    private lateinit var sendStatus: TextView
    private lateinit var smsBtn: Button
    private lateinit var smsStatus: TextView
    private lateinit var bannerTitle: TextView
    private lateinit var bannerSub: TextView
    private lateinit var reportBox: LinearLayout
    private var lastReport: JSONObject? = null
    private val prefs by lazy { getSharedPreferences("hold_agent", Context.MODE_PRIVATE) }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun rounded(fill: Int, stroke: Int = 0, radiusDp: Int = 14, strokeDp: Int = 1): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(radiusDp).toFloat()
            setColor(fill)
            if (stroke != 0) setStroke(dp(strokeDp), stroke)
        }

    private fun grad(top: Int, bottom: Int, radiusDp: Int = 14, stroke: Int = 0): GradientDrawable =
        GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(top, bottom)).apply {
            cornerRadius = dp(radiusDp).toFloat()
            if (stroke != 0) setStroke(dp(1), stroke)
        }

    private fun label(s: String, size: Float, color: Int): TextView = TextView(this).apply {
        text = s; textSize = size; setTextColor(color)
        typeface = Typeface.create("sans-serif", Typeface.NORMAL)
        setLineSpacing(0f, 1.25f)
    }

    private fun bold(s: String, size: Float, color: Int): TextView = label(s, size, color).apply {
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    }

    private fun caps(s: String, color: Int): TextView = label(s, 10.5f, color).apply {
        letterSpacing = 0.12f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setPadding(0, dp(10), 0, dp(6))
    }

    private fun input(hint: String, uri: Boolean = false): EditText = EditText(this).apply {
        this.hint = hint
        inputType = if (uri) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
                    else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        setSingleLine(true)
        textSize = 15f
        setTextColor(textC)
        setHintTextColor(faint)
        background = rounded(panel2, line2, 14)
        setPadding(dp(14), dp(13), dp(14), dp(13))
        minHeight = dp(50)
        includeFontPadding = false
    }

    private fun primary(label: String): Button = Button(this).apply {
        text = label
        isAllCaps = false
        textSize = 15.5f
        setTextColor(Color.WHITE)
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        background = grad(blue, blueD, 16)
        setPadding(dp(14), dp(13), dp(14), dp(13))
        minHeight = dp(52)
        minimumHeight = dp(52)
        stateListAnimator = null
        elevation = dp(6).toFloat()
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) }
    }

    private fun ghost(label: String): Button = Button(this).apply {
        text = label
        isAllCaps = false
        textSize = 14.5f
        setTextColor(textC)
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        background = rounded(panel2, line2, 14)
        setPadding(dp(14), dp(12), dp(14), dp(12))
        minHeight = dp(48)
        minimumHeight = dp(48)
        stateListAnimator = null
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) }
    }

    private fun card(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(panel, line, 18)
        setPadding(dp(16), dp(16), dp(16), dp(16))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(14) }
    }

    private fun statusLine(): TextView = TextView(this).apply {
        textSize = 13.5f
        setTextColor(muted)
        setPadding(dp(2), dp(8), dp(2), 0)
        visibility = View.GONE
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = bg
        window.navigationBarColor = bg

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(36))
            setBackgroundColor(bg)
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val mark = TextView(this).apply {
            text = "H"
            textSize = 18f
            setTextColor(Color.WHITE)
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            gravity = Gravity.CENTER
            background = grad(blue, blueD, 12)
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(40))
        }
        header.addView(mark)
        val titles = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        titles.addView(bold("HOLD", 18f, textC).apply { letterSpacing = 0.12f })
        titles.addView(label("DEVICE AGENT", 8.5f, muted).apply { letterSpacing = 0.18f })
        header.addView(titles, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(10) })
        val pill = bold("v" + BuildConfig.VERSION_NAME, 10.5f, muted).apply {
            setPadding(dp(10), dp(5), dp(10), dp(5))
            background = rounded(panel, line, 14)
        }
        header.addView(pill)
        root.addView(header)

        root.addView(bold("Device protection", 25f, textC), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(22) })
        root.addView(label("Enroll this device with your organization, scan it, and send the report to your Hold platform.", 13.5f, muted), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(4) })

        val banner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = grad(Color.parseColor("#164238"), Color.parseColor("#0B2428"), 18, Color.parseColor("#1F8F72"))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(16) }
        }
        val bIcon = TextView(this).apply {
            text = "H"
            textSize = 16f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            background = grad(blue, blueD, 12)
            layoutParams = LinearLayout.LayoutParams(dp(42), dp(42))
        }
        banner.addView(bIcon)
        val bText = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        bannerTitle = bold("Not enrolled yet", 15.5f, textC)
        bannerSub = label("Enter your platform URL and enrollment token below.", 12f, Color.parseColor("#9FDCC9"))
        bText.addView(bannerTitle)
        bText.addView(bannerSub, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2) })
        banner.addView(bText, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(12) })
        root.addView(banner)

        val connection = card()
        connection.addView(bold("Connection", 16.5f, textC))
        connection.addView(caps("PLATFORM URL", muted))
        serverInput = input("https://hold.example.com", uri = true)
        connection.addView(serverInput)
        connection.addView(caps("ENROLLMENT TOKEN", muted))
        tokenInput = input("hx_enroll_...")
        connection.addView(tokenInput)
        val helpBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(Color.parseColor("#10265C"), blue, 12)
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) }
        }
        helpBox.addView(bold("Where do I get these?", 12.5f, Color.parseColor("#9FC0FF")))
        helpBox.addView(label("Your workspace admin creates both in the Hold platform dashboard, under Setup → Create enrollment token. The platform URL is the HTTPS address where your organization runs the Hold platform, for example https://hold.yourcompany.com. The token works once and expires.", 12f, Color.parseColor("#D3E0FF")), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(4) })
        connection.addView(helpBox)
        enrollBtn = primary("Enroll this device")
        connection.addView(enrollBtn)
        enrollStatus = statusLine()
        connection.addView(enrollStatus)
        root.addView(connection)

        val checks = card()
        checks.addView(bold("Device checks", 16.5f, textC))
        checks.addView(label("Checks installed apps, permissions, risky combinations and patch age on this phone.", 12.5f, muted), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(4) })
        scanBtn = primary("Run device scan")
        checks.addView(scanBtn)
        scanStatus = statusLine()
        checks.addView(scanStatus)
        sendBtn = ghost("Send report")
        checks.addView(sendBtn)
        sendStatus = statusLine()
        checks.addView(sendStatus)
        smsBtn = ghost("Check SMS inbox (optional)")
        checks.addView(smsBtn)
        smsStatus = statusLine()
        checks.addView(smsStatus)
        root.addView(checks)

        val reportCard = card()
        reportCard.addView(bold("Last report", 16.5f, textC))
        reportBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) }
        }
        reportBox.addView(label("Run a device scan to see findings here.", 13f, muted))
        reportCard.addView(reportBox)
        root.addView(reportCard)

        root.addView(label("Reports go only to your platform URL over HTTPS. Hold does not send SMS or upload your messages. SMS is checked on this phone only when you allow it.", 12f, faint), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(16) })

        val scroll = ScrollView(this).apply {
            setBackgroundColor(bg)
            isFillViewport = true
            addView(root)
        }
        setContentView(scroll)

        prefs.getString("server_url", "")?.let { if (it.isNotBlank()) serverInput.setText(it) }
        loadManagedRestrictions()
        updateBanner()

        enrollBtn.setOnClickListener { enroll() }
        scanBtn.setOnClickListener { runScan() }
        sendBtn.setOnClickListener { sendReport() }
        smsBtn.setOnClickListener { checkSms() }
    }

    private fun updateBanner() {
        val dt = SecureStore.get(this, "device_token")
        if (!dt.isNullOrBlank()) {
            bannerTitle.text = "This device is enrolled"
            bannerSub.text = "Ready to scan and send reports to your workspace."
        } else {
            bannerTitle.text = "Not enrolled yet"
            bannerSub.text = "Enter your platform URL and enrollment token below."
        }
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

    private fun setStatus(view: TextView, msg: String, error: Boolean = false) {
        runOnUiThread {
            view.text = msg
            view.setTextColor(if (error) red else textC)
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
            Toast.makeText(applicationContext, "Enter the platform URL and enrollment token.", Toast.LENGTH_SHORT).show()
            return
        }
        if (!url.startsWith("https://")) {
            setStatus(enrollStatus, "The platform URL must start with https://", true)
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
                runOnUiThread {
                    tokenInput.setText("")
                    updateBanner()
                    Toast.makeText(applicationContext, "Device enrolled.", Toast.LENGTH_SHORT).show()
                }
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
                if (checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED) {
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
                runOnUiThread { renderReport(appCount, findings) }
            } catch (e: Exception) {
                setStatus(scanStatus, "Scan failed: ${e.message}", true)
            } finally {
                setBusy(scanBtn, false, "Scanning…", "Run device scan")
            }
        }.start()
    }

    private fun renderReport(appCount: Int, findings: List<Finding>) {
        reportBox.removeAllViews()
        val summary = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        summary.addView(bold(appCount.toString(), 22f, textC))
        summary.addView(label("  apps checked  ·  ", 12.5f, muted))
        summary.addView(bold(findings.size.toString(), 22f, if (findings.isEmpty()) green else amber))
        summary.addView(label("  findings", 12.5f, muted))
        reportBox.addView(summary)
        if (findings.isEmpty()) {
            reportBox.addView(label("No risk found on this device.", 13f, green), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
            return
        }
        for (f in findings.take(12)) {
            val isHigh = f.severity.equals("high", true)
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = rounded(if (isHigh) redBg else amberBg, if (isHigh) red else amber, 12)
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) }
            }
            row.addView(bold(f.severity.uppercase(), 10.5f, if (isHigh) red else amber).apply { letterSpacing = 0.12f })
            row.addView(bold(f.title, 13.5f, textC), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(3) })
            row.addView(label(f.detail, 12.5f, Color.parseColor("#C9D6E8")), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2) })
            reportBox.addView(row)
        }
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
                runOnUiThread { Toast.makeText(applicationContext, "Report sent to your workspace.", Toast.LENGTH_SHORT).show() }
            } catch (e: Exception) {
                setStatus(sendStatus, "Send failed: ${e.message}", true)
            } finally {
                setBusy(sendBtn, false, "Sending…", "Send report")
            }
        }.start()
    }

    private fun checkSms() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 42)
        }
        if (checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS), 41)
            setStatus(smsStatus, "Allow SMS permission, then tap again.", true)
            return
        }
        setBusy(smsBtn, true, "Checking…", "Check SMS inbox (optional)")
        setStatus(smsStatus, "Checking recent SMS…")
        Thread {
            val fs = smsFindings()
            setStatus(smsStatus, if (fs.isEmpty()) "No scam words found in recent SMS." else "Found ${fs.size} risky SMS. Run a device scan to include them.")
            setBusy(smsBtn, false, "Checking…", "Check SMS inbox (optional)")
        }.start()
    }

    private fun smsFindings(): List<Finding> {
        val out = ArrayList<Finding>()
        try {
            val cursor = contentResolver.query(Uri.parse("content://sms/inbox"), arrayOf("body"), null, null, "date DESC")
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
