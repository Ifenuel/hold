package online.eagleeye.holdphone;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.speech.RecognizerIntent;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {
    private static final int REQ_SMS = 1, REQ_MIC = 2, REQ_INBOX = 3, REQ_VOICE = 100;
    private static final int BG = Color.parseColor("#0A0D12"), PANEL = Color.parseColor("#11161E"),
        PANEL2 = Color.parseColor("#151B25"), TEXT = Color.parseColor("#F4F1EA"),
        MUTED = Color.parseColor("#8E96A3"), AMBER = Color.parseColor("#FFB224"),
        BLUE = Color.parseColor("#3D6BFF"), RED = Color.parseColor("#FF6B5E"),
        GREEN = Color.parseColor("#3DD68C"), LINE = Color.parseColor("#26303D");

    private EditText messageInput, phoneInput;
    private RadioGroup modeGroup;
    private RadioButton rbSms, rbCall;
    private TextView permissionView, resultView;
    private boolean pendingVoice = false;

    private int dp(float v) { return Math.round(v * getResources().getDisplayMetrics().density); }
    private GradientDrawable box(int fill, int stroke, float radius) {
        GradientDrawable g = new GradientDrawable(); g.setColor(fill);
        if (stroke != 0) g.setStroke(dp(1), stroke); g.setCornerRadius(dp(radius)); return g;
    }
    private TextView label(String s, int size, int color) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(size); t.setTextColor(color);
        t.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL)); return t;
    }
    private Button button(String text, boolean primary) {
        Button b = new Button(this); b.setText(text); b.setAllCaps(false); b.setTextSize(15);
        b.setTextColor(primary ? Color.parseColor("#14100A") : TEXT);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setBackground(box(primary ? AMBER : PANEL2, primary ? 0 : LINE, 12));
        b.setPadding(dp(14), dp(12), dp(14), dp(12)); b.setMinHeight(dp(48));
        return b;
    }

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        ScrollView scroll = new ScrollView(this); scroll.setBackgroundColor(BG); scroll.setFillViewport(true);
        LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(22), dp(20), dp(30)); scroll.addView(root);

        TextView kicker = label("HOLD  /  PHONE GUARD", 11, AMBER);
        kicker.setLetterSpacing(0.14f); root.addView(kicker);
        TextView h1 = label("Check SMS and call words before you act.", 28, TEXT);
        h1.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL)); h1.setPadding(0, dp(10), 0, dp(8)); root.addView(h1);
        TextView intro = label("This app reads SMS on this phone and sends a HOLD or CHECK alert when the words look like a scam. For a call, paste or speak the words. Android does not let this app record live call audio.", 14, MUTED);
        intro.setLineSpacing(dp(3), 1f); root.addView(intro);

        LinearLayout permCard = new LinearLayout(this); permCard.setOrientation(LinearLayout.VERTICAL);
        permCard.setBackground(box(PANEL, LINE, 14)); permCard.setPadding(dp(16), dp(16), dp(16), dp(16));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(18); root.addView(permCard, lp);
        permissionView = label("", 13, TEXT); permissionView.setLineSpacing(dp(2), 1f); permCard.addView(permissionView);
        Button permBtn = button("Enable SMS protection", true);
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT); bp.topMargin = dp(12);
        permCard.addView(permBtn, bp);
        permBtn.setOnClickListener(v -> {
            if (smsOn()) { Toast.makeText(getApplicationContext(), "SMS protection is already on.", Toast.LENGTH_SHORT).show(); }
            else {
                Toast.makeText(getApplicationContext(), "Allow SMS and notification access.", Toast.LENGTH_SHORT).show();
                requestPermissions(new String[]{Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS, Manifest.permission.POST_NOTIFICATIONS}, REQ_SMS);
            }
        });

        TextView sec1 = label("CHECK A MESSAGE OR CALL TEXT", 11, MUTED); sec1.setLetterSpacing(0.1f);
        LinearLayout.LayoutParams s1p = new LinearLayout.LayoutParams(-1, -2); s1p.topMargin = dp(24); root.addView(sec1, s1p);

        modeGroup = new RadioGroup(this); modeGroup.setOrientation(RadioGroup.HORIZONTAL);
        rbSms = new RadioButton(this); rbSms.setText("SMS / chat"); rbSms.setTextColor(TEXT); rbSms.setId(View.generateViewId());
        rbCall = new RadioButton(this); rbCall.setText("Call transcript"); rbCall.setTextColor(TEXT); rbCall.setId(View.generateViewId());
        modeGroup.addView(rbSms); modeGroup.addView(rbCall); rbSms.setChecked(true);
        LinearLayout.LayoutParams mgp = new LinearLayout.LayoutParams(-1, -2); mgp.topMargin = dp(12); root.addView(modeGroup, mgp);

        phoneInput = new EditText(this); phoneInput.setHint("Sender or caller number (optional)"); phoneInput.setHintTextColor(MUTED);
        phoneInput.setTextColor(TEXT); phoneInput.setTextSize(15); phoneInput.setSingleLine(true);
        phoneInput.setBackground(box(PANEL, LINE, 12)); phoneInput.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams pip = new LinearLayout.LayoutParams(-1, -2); pip.topMargin = dp(10); root.addView(phoneInput, pip);

        messageInput = new EditText(this); messageInput.setHint("Paste the SMS or the words from the call here.");
        messageInput.setHintTextColor(MUTED); messageInput.setTextColor(TEXT); messageInput.setTextSize(15);
        messageInput.setGravity(Gravity.TOP | Gravity.START); messageInput.setMinLines(4); messageInput.setMaxLines(10);
        messageInput.setBackground(box(PANEL, LINE, 12)); messageInput.setPadding(dp(14), dp(14), dp(14), dp(14));
        LinearLayout.LayoutParams mip = new LinearLayout.LayoutParams(-1, -2); mip.topMargin = dp(10); root.addView(messageInput, mip);

        LinearLayout row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(-1, -2); rp.topMargin = dp(12); root.addView(row, rp);
        Button checkBtn = button("Check message", true);
        LinearLayout.LayoutParams cb = new LinearLayout.LayoutParams(0, -2, 1.15f); row.addView(checkBtn, cb);
        Button voiceBtn = button("Speak transcript", false);
        LinearLayout.LayoutParams vb = new LinearLayout.LayoutParams(0, -2, 0.9f); vb.leftMargin = dp(10); row.addView(voiceBtn, vb);
        checkBtn.setOnClickListener(v -> runCheck(true));
        voiceBtn.setOnClickListener(v -> {
            if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                pendingVoice = true;
                Toast.makeText(getApplicationContext(), "Allow microphone so Android can type your spoken words.", Toast.LENGTH_SHORT).show();
                requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_MIC);
            } else startVoice();
        });

        Button inboxBtn = button("Scan last 30 SMS in inbox", false);
        LinearLayout.LayoutParams ibp = new LinearLayout.LayoutParams(-1, -2); ibp.topMargin = dp(10); root.addView(inboxBtn, ibp);
        inboxBtn.setOnClickListener(v -> scanInbox());

        resultView = label("", 14, TEXT); resultView.setVisibility(View.GONE); resultView.setLineSpacing(dp(3), 1f);
        resultView.setPadding(dp(16), dp(16), dp(16), dp(16));
        LinearLayout.LayoutParams rvp = new LinearLayout.LayoutParams(-1, -2); rvp.topMargin = dp(18); root.addView(resultView, rvp);

        TextView note = label("Permissions: Hold uses SMS access only to check incoming messages on this phone. It does not send SMS, does not call anyone and does not upload your messages. This app is a checker, not a full antivirus or live call recorder.", 12, MUTED);
        note.setLineSpacing(dp(2), 1f); LinearLayout.LayoutParams np = new LinearLayout.LayoutParams(-1, -2); np.topMargin = dp(22); root.addView(note, np);

        setContentView(scroll);
        handleIntent(getIntent());
    }

    private boolean smsOn() {
        return checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
            && checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED;
    }
    private void updateStatus() {
        boolean sms = smsOn();
        boolean notif = Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        String last = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).getString("last_alert", "");
        StringBuilder sb = new StringBuilder();
        sb.append("SMS protection: ").append(sms ? "ON" : "OFF");
        sb.append(notif ? "  ·  Notifications: ON" : "  ·  Notifications: OFF");
        if (sms && notif) sb.append("\nNew SMS is checked on this phone. A HOLD or CHECK SMS gives a notification. Normal OTP messages are not flagged.");
        else sb.append("\nTap the button and allow SMS and notifications.");
        if (!last.isEmpty()) sb.append("\nLast SMS checked: ").append(last.length() > 130 ? last.substring(0, 130) + "..." : last);
        permissionView.setText(sb.toString());
    }
    @Override protected void onResume() { super.onResume(); if (permissionView != null) updateStatus(); }
    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        updateStatus();
        if (requestCode == REQ_MIC) {
            boolean ok = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            if (ok && pendingVoice) startVoice(); else Toast.makeText(getApplicationContext(), ok ? "Microphone allowed." : "Microphone permission is needed for voice typing.", Toast.LENGTH_SHORT).show();
        } else if (requestCode == REQ_INBOX) {
            boolean ok = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            if (ok) scanInbox(); else Toast.makeText(getApplicationContext(), "SMS permission is needed to scan the inbox.", Toast.LENGTH_SHORT).show();
        } else if (requestCode == REQ_SMS) {
            Toast.makeText(getApplicationContext(), smsOn() ? "SMS protection is ON." : "SMS permission was not allowed.", Toast.LENGTH_SHORT).show();
        }
    }
    private void startVoice() {
        pendingVoice = false;
        Toast.makeText(getApplicationContext(), "Speak now. Put the call on speaker if you can.", Toast.LENGTH_SHORT).show();
        Intent i = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
        i.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
        i.putExtra(RecognizerIntent.EXTRA_LANGUAGE, Locale.getDefault().toString());
        i.putExtra(RecognizerIntent.EXTRA_PROMPT, "Speak the words from the call");
        try { startActivityForResult(i, REQ_VOICE); }
        catch (Exception e) { Toast.makeText(getApplicationContext(), "Voice typing is not available on this phone. Paste the words instead.", Toast.LENGTH_LONG).show(); }
    }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VOICE && resultCode == RESULT_OK && data != null) {
            ArrayList<String> matches = data.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS);
            if (matches != null && !matches.isEmpty()) {
                rbCall.setChecked(true); messageInput.setText(matches.get(0)); runCheck(true);
            }
        }
    }
    private void handleIntent(Intent intent) {
        if (intent == null) return;
        String text = intent.getStringExtra("text");
        if (text == null || text.trim().isEmpty()) return;
        String kind = intent.getStringExtra("kind");
        String phone = intent.getStringExtra("phone");
        if ("call".equalsIgnoreCase(kind)) rbCall.setChecked(true); else rbSms.setChecked(true);
        phoneInput.setText(phone == null ? "" : phone);
        messageInput.setText(text);
        runCheck(false);
    }
    @Override protected void onNewIntent(Intent intent) { super.onNewIntent(intent); setIntent(intent); handleIntent(intent); }
    private void runCheck(boolean toast) {
        String text = messageInput.getText().toString();
        String kind = rbCall.isChecked() ? "call" : "sms";
        String phone = phoneInput.getText().toString();
        ScamText.Result r = ScamText.analyze(text, kind, phone);
        int color = "HOLD".equals(r.verdict) ? RED : ("CHECK".equals(r.verdict) ? AMBER : GREEN);
        resultView.setBackground(box(PANEL, color, 14));
        resultView.setText(ScamText.plainSummary(r)); resultView.setTextColor(TEXT); resultView.setVisibility(View.VISIBLE);
        if (toast) Toast.makeText(getApplicationContext(), "Hold: " + r.verdict, Toast.LENGTH_SHORT).show();
    }
    private void scanInbox() {
        if (checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            Toast.makeText(getApplicationContext(), "Allow SMS permission to scan the last 30 inbox SMS.", Toast.LENGTH_SHORT).show();
            requestPermissions(new String[]{Manifest.permission.READ_SMS}, REQ_INBOX); return;
        }
        Toast.makeText(getApplicationContext(), "Scanning last 30 SMS...", Toast.LENGTH_SHORT).show();
        new Thread(() -> {
            int total = 0, hold = 0, check = 0; StringBuilder flagged = new StringBuilder();
            try (Cursor c = getContentResolver().query(Uri.parse("content://sms/inbox"), new String[]{"address", "body"}, null, null, "date DESC LIMIT 30")) {
                if (c != null) while (c.moveToNext() && total < 30) {
                    total++; String address = c.getString(0) == null ? "" : c.getString(0); String body = c.getString(1) == null ? "" : c.getString(1);
                    ScamText.Result r = ScamText.analyze(body, "sms", address);
                    if ("HOLD".equals(r.verdict) || "CHECK".equals(r.verdict)) {
                        if ("HOLD".equals(r.verdict)) hold++; else check++;
                        if (flagged.length() < 900) flagged.append(r.verdict).append(" | ").append(address).append(": ").append(body.length() > 90 ? body.substring(0, 90) + "..." : body).append("\n\n");
                    }
                }
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(getApplicationContext(), "Could not read the SMS inbox. Check SMS permission.", Toast.LENGTH_LONG).show());
                return;
            }
            final int t = total, h = hold, ck = check; final String flagText = flagged.toString();
            runOnUiThread(() -> {
                resultView.setBackground(box(PANEL, (h > 0 ? RED : (ck > 0 ? AMBER : GREEN)), 14));
                StringBuilder sb = new StringBuilder(); sb.append("INBOX SCAN\n"); sb.append("Checked ").append(t).append(" recent SMS.\n"); sb.append(h).append(" HOLD, ").append(ck).append(" CHECK.\n\n");
                sb.append(flagText.isEmpty() ? "No known scam sign found in the last 30 SMS." : flagText);
                sb.append("\nTap a flagged SMS in your phone app to check the full words."); resultView.setText(sb.toString()); resultView.setVisibility(View.VISIBLE);
                Toast.makeText(getApplicationContext(), "Inbox scan: " + h + " HOLD, " + ck + " CHECK.", Toast.LENGTH_SHORT).show();
            });
        }).start();
    }
}
