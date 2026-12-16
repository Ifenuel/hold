package online.eagleeye.holdphone;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.media.AudioAttributes;
import android.media.MediaPlayer;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.speech.RecognitionListener;
import android.speech.RecognizerIntent;
import android.speech.SpeechRecognizer;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.IntConsumer;

public class MainActivity extends Activity {
    private static final int REQ_SMS = 1, REQ_MIC = 2, REQ_PHONE = 3, REQ_INBOX = 4, REQ_VOICE = 100, REQ_FILE_TEXT = 201, REQ_FILE_AUDIO = 202;

    private static final int BG = Color.parseColor("#0D1626"), PANEL = Color.parseColor("#132139"),
        PANEL2 = Color.parseColor("#182A46"), LINE = Color.parseColor("#263A57"), LINE2 = Color.parseColor("#3A547A"),
        TEXT = Color.parseColor("#F2F6FF"), MUTED = Color.parseColor("#B6C4DB"),
        BLUE = Color.parseColor("#2442F5"), BLUE_SOFT = Color.parseColor("#1A2E59"),
        RED = Color.parseColor("#FF948A"), AMBER = Color.parseColor("#FFC45C"), GREEN = Color.parseColor("#6FE0A6");

    private static final String[] KIND_OPTIONS = {"SMS or chat message", "Call transcript"};
    private static final String[] SCAN_OPTIONS = {"Last 30 messages", "Last 100 messages", "Last 7 days", "All inbox messages"};

    private TextView headerChip;
    private final ScrollView[] tabs = new ScrollView[4];
    private final View[] navDots = new View[4];
    private final TextView[] navLabels = new TextView[4];

    private int checkKind = 0;
    private TextView kindField;
    private EditText phoneInput, messageInput;
    private LinearLayout checkResult;

    private Switch callWatchSwitch;
    private TextView callWatchStatus, listenStatus, liveTranscript, uploadName;
    private Button listenBtn;
    private LinearLayout liveResult, audioButtons;
    private Uri audioUri;

    private int scanScope = 0;
    private TextView scanField, scanSummary;
    private LinearLayout scanList;
    private Button scanBtn;

    private TextView settingsSms, settingsPerm, settingsWatch;

    private SpeechRecognizer recognizer;
    private boolean listening = false;
    private String committed = "";
    private String lastAlarmVerdict = "";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private MediaPlayer player;

    private boolean pendingVoice = false, pendingListen = false, pendingCallWatch = false, pendingScan = false, pendingPlayAudio = false;
    private boolean updatingUi = false;
    private boolean receiverOn = false;

    private final BroadcastReceiver callStartedReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            switchTab(1);
            if (!listening && micOn()) startListening();
        }
    };

    private int dp(float v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    private GradientDrawable box(int fill, int stroke, float radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        if (stroke != 0) g.setStroke(dp(1), stroke);
        g.setCornerRadius(dp(radius));
        return g;
    }

    private TextView label(String s, float size, int color) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(size); t.setTextColor(color);
        t.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        return t;
    }

    private TextView bold(String s, float size, int color) {
        TextView t = label(s, size, color);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    private TextView smallCaps(String s, int color) {
        TextView t = label(s, 11, color);
        t.setLetterSpacing(0.12f);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    private Button button(String text, boolean primary) {
        Button b = new Button(this);
        b.setText(text); b.setAllCaps(false); b.setTextSize(15);
        b.setTextColor(primary ? Color.WHITE : TEXT);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setBackground(box(primary ? BLUE : PANEL2, primary ? 0 : LINE2, 12));
        b.setPadding(dp(14), dp(12), dp(14), dp(12));
        b.setMinHeight(dp(50));
        b.setStateListAnimator(null);
        return b;
    }

    private LinearLayout.LayoutParams match(int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(top);
        return p;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(box(PANEL, LINE, 16));
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        return c;
    }

    private EditText input(String hint, boolean multiline) {
        EditText e = new EditText(this);
        e.setHint(hint); e.setHintTextColor(MUTED); e.setTextColor(TEXT); e.setTextSize(15);
        e.setBackground(box(PANEL2, LINE2, 12));
        e.setPadding(dp(14), dp(12), dp(14), dp(12));
        if (multiline) {
            e.setGravity(Gravity.TOP | Gravity.START);
            e.setMinLines(4); e.setMaxLines(10);
            e.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE | android.text.InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        } else {
            e.setSingleLine(true);
        }
        return e;
    }

    private TextView dropdown(TextView field, final String[] options, final int selected, final IntConsumer onPick) {
        field.setText(options[selected] + "   \u25BE");
        field.setTag(selected);
        field.setOnClickListener(v -> {
            int current = field.getTag() instanceof Integer ? (Integer) field.getTag() : 0;
            new AlertDialog.Builder(MainActivity.this)
                .setTitle("Choose one")
                .setSingleChoiceItems(options, current, (d, which) -> {
                    field.setTag(which);
                    field.setText(options[which] + "   \u25BE");
                    d.dismiss();
                    onPick.accept(which);
                })
                .show();
        });
        return field;
    }

    private ScrollView tabScroll() {
        ScrollView s = new ScrollView(this);
        s.setBackgroundColor(BG);
        s.setFillViewport(true);
        s.setLayoutParams(new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        s.setVisibility(View.GONE);
        return s;
    }

    private LinearLayout page(ScrollView s) {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(16), dp(18), dp(28));
        s.addView(root);
        return root;
    }

    private void addTitle(LinearLayout root, String title, String sub) {
        root.addView(bold(title, 26, TEXT));
        TextView p = label(sub, 14.5f, MUTED);
        p.setLineSpacing(dp(3), 1f);
        root.addView(p, match(6));
    }

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(PANEL);
        CallWatchService.createChannels(this);

        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(BG);
        screen.setFitsSystemWindows(true);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(18), dp(12), dp(18), dp(10));
        header.setBackgroundColor(BG);
        TextView mark = bold("H", 17, Color.WHITE);
        mark.setGravity(Gravity.CENTER);
        mark.setBackground(box(BLUE, 0, 9));
        header.addView(mark, new LinearLayout.LayoutParams(dp(32), dp(32)));
        LinearLayout brandBox = new LinearLayout(this);
        brandBox.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams bbp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        bbp.leftMargin = dp(10);
        TextView brand = bold("HOLD", 16, TEXT);
        brand.setLetterSpacing(0.12f);
        brandBox.addView(brand);
        TextView brandSub = label("PHONE GUARD", 9.5f, MUTED);
        brandSub.setLetterSpacing(0.16f);
        brandBox.addView(brandSub);
        header.addView(brandBox, bbp);
        headerChip = bold("SMS OFF", 11, MUTED);
        headerChip.setPadding(dp(10), dp(5), dp(10), dp(5));
        headerChip.setBackground(box(PANEL, LINE, 20));
        header.addView(headerChip);
        screen.addView(header);

        FrameLayout contentFrame = new FrameLayout(this);
        screen.addView(contentFrame, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        for (int i = 0; i < 4; i++) {
            tabs[i] = tabScroll();
            contentFrame.addView(tabs[i]);
        }
        buildCheckTab();
        buildCallsTab();
        buildScanTab();
        buildSettingsTab();

        View div = new View(this);
        div.setBackgroundColor(LINE);
        screen.addView(div, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)));

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setBackgroundColor(PANEL);
        nav.setPadding(dp(6), dp(6), dp(6), dp(8));
        String[] names = {"Check", "Calls", "Scan", "Settings"};
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            LinearLayout cell = new LinearLayout(this);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER);
            cell.setMinimumHeight(dp(52));
            cell.setClickable(true);
            navDots[i] = new View(this);
            navDots[i].setBackground(box(BLUE, 0, 2));
            LinearLayout.LayoutParams dotp = new LinearLayout.LayoutParams(dp(18), dp(3));
            dotp.bottomMargin = dp(5);
            cell.addView(navDots[i], dotp);
            navLabels[i] = bold(names[i], 12.5f, MUTED);
            cell.addView(navLabels[i]);
            cell.setOnClickListener(v -> switchTab(idx));
            nav.addView(cell, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        }
        screen.addView(nav, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        setContentView(screen);
        switchTab(0);
        refreshStatus();
        handleIntent(getIntent());
    }

    private void buildCheckTab() {
        LinearLayout root = page(tabs[0]);
        addTitle(root, "Check a message or call", "Hold checks the words for scam signs. It runs on this phone and does not upload your text.");

        LinearLayout c = card();
        root.addView(c, match(18));
        c.addView(smallCaps("WHAT DO YOU WANT TO CHECK", MUTED));
        kindField = label("", 15, TEXT);
        kindField.setBackground(box(PANEL2, LINE2, 12));
        kindField.setPadding(dp(14), dp(14), dp(14), dp(14));
        kindField.setMinHeight(dp(50));
        dropdown(kindField, KIND_OPTIONS, 0, which -> checkKind = which);
        c.addView(kindField, match(8));

        c.addView(smallCaps("SENDER OR CALLER NUMBER (OPTIONAL)", MUTED), match(14));
        phoneInput = input("For example 0803 000 0000", false);
        c.addView(phoneInput, match(8));

        c.addView(smallCaps("MESSAGE OR CALL WORDS", MUTED), match(14));
        messageInput = input("Paste the SMS, chat or the words from the call here.", true);
        c.addView(messageInput, match(8));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button speakBtn = button("Speak instead", false);
        speakBtn.setOnClickListener(v -> speakIntoMessage());
        Button clearBtn = button("Clear", false);
        clearBtn.setOnClickListener(v -> { messageInput.setText(""); checkResult.setVisibility(View.GONE); });
        LinearLayout.LayoutParams l1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        l1.topMargin = dp(10);
        row.addView(speakBtn, l1);
        LinearLayout.LayoutParams l2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        l2.topMargin = dp(10); l2.leftMargin = dp(10);
        row.addView(clearBtn, l2);
        c.addView(row);

        Button checkBtn = button("Check now", true);
        LinearLayout.LayoutParams cbp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cbp.topMargin = dp(12);
        checkBtn.setOnClickListener(v -> {
            if (messageInput.getText().toString().trim().isEmpty()) {
                Toast.makeText(getApplicationContext(), "Paste the words or tap Speak instead.", Toast.LENGTH_SHORT).show();
                return;
            }
            runCheck(true);
        });
        c.addView(checkBtn, cbp);

        checkResult = new LinearLayout(this);
        checkResult.setOrientation(LinearLayout.VERTICAL);
        checkResult.setVisibility(View.GONE);
        root.addView(checkResult, match(14));
    }

    private void buildCallsTab() {
        LinearLayout root = page(tabs[1]);
        addTitle(root, "Calls", "Hold can see when a call starts. Android blocks apps from hearing the call line, so Hold listens through the microphone when you put the call on speaker.");

        LinearLayout watchCard = card();
        root.addView(watchCard, match(18));
        LinearLayout watchTop = new LinearLayout(this);
        watchTop.setOrientation(LinearLayout.HORIZONTAL);
        watchTop.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout watchText = new LinearLayout(this);
        watchText.setOrientation(LinearLayout.VERTICAL);
        watchText.addView(bold("Call watch", 16, TEXT));
        callWatchStatus = label("Off", 13, MUTED);
        watchText.addView(callWatchStatus);
        watchTop.addView(watchText, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        callWatchSwitch = new Switch(this);
        callWatchSwitch.setShowText(false);
        watchTop.addView(callWatchSwitch);
        watchCard.addView(watchTop);
        TextView watchNote = label("When a call starts, Hold sends a heads-up. Tap it and Hold starts listening for scam words. Hold does not listen unless you turn on call watch or start live listen.", 12.5f, MUTED);
        watchNote.setLineSpacing(dp(2), 1f);
        watchCard.addView(watchNote, match(10));
        callWatchSwitch.setOnCheckedChangeListener((cb, checked) -> {
            if (updatingUi) return;
            if (checked) {
                if (!phoneStateOn()) {
                    pendingCallWatch = true;
                    updatingUi = true; callWatchSwitch.setChecked(false); updatingUi = false;
                    Toast.makeText(getApplicationContext(), "Allow phone access so Hold can see calls.", Toast.LENGTH_SHORT).show();
                    requestPermissions(new String[]{Manifest.permission.READ_PHONE_STATE}, REQ_PHONE);
                } else startCallWatch();
            } else stopCallWatch();
        });

        LinearLayout liveCard = card();
        root.addView(liveCard, match(14));
        liveCard.addView(smallCaps("LIVE CALL CHECK", MUTED));
        listenStatus = label("Stopped. Put the call on speaker, then tap Start listening.", 13.5f, MUTED);
        listenStatus.setLineSpacing(dp(2), 1f);
        liveCard.addView(listenStatus, match(8));
        liveTranscript = label("Words Hold hears will appear here.", 13.5f, TEXT);
        liveTranscript.setTypeface(Typeface.create("monospace", Typeface.NORMAL));
        liveTranscript.setBackground(box(PANEL2, LINE, 10));
        liveTranscript.setPadding(dp(12), dp(12), dp(12), dp(12));
        liveTranscript.setMinHeight(dp(72));
        liveTranscript.setLineSpacing(dp(2), 1f);
        liveCard.addView(liveTranscript, match(10));
        listenBtn = button("Start listening on speaker", true);
        listenBtn.setOnClickListener(v -> {
            if (listening) stopListening(); else startListening();
        });
        liveCard.addView(listenBtn, match(12));
        liveResult = new LinearLayout(this);
        liveResult.setOrientation(LinearLayout.VERTICAL);
        liveResult.setVisibility(View.GONE);
        liveCard.addView(liveResult, match(12));

        LinearLayout upCard = card();
        root.addView(upCard, match(14));
        upCard.addView(smallCaps("UPLOAD A TRANSCRIPT OR RECORDING", MUTED));
        TextView upNote = label("Choose a text transcript (.txt) and Hold checks it now. Choose an audio recording and Hold plays it out loud while it listens and flags scam words.", 12.5f, MUTED);
        upNote.setLineSpacing(dp(2), 1f);
        upCard.addView(upNote, match(8));
        uploadName = label("No file chosen yet.", 13, MUTED);
        upCard.addView(uploadName, match(10));
        LinearLayout upRow = new LinearLayout(this);
        upRow.setOrientation(LinearLayout.HORIZONTAL);
        Button textBtn = button("Text transcript", false);
        textBtn.setOnClickListener(v -> pickFile("text/*", REQ_FILE_TEXT));
        Button audioBtn = button("Audio recording", false);
        audioBtn.setOnClickListener(v -> pickFile("audio/*", REQ_FILE_AUDIO));
        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        p1.topMargin = dp(10);
        upRow.addView(textBtn, p1);
        LinearLayout.LayoutParams p2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        p2.topMargin = dp(10); p2.leftMargin = dp(10);
        upRow.addView(audioBtn, p2);
        upCard.addView(upRow);
        audioButtons = new LinearLayout(this);
        audioButtons.setOrientation(LinearLayout.HORIZONTAL);
        audioButtons.setVisibility(View.GONE);
        Button playBtn = button("Play and listen", true);
        playBtn.setOnClickListener(v -> playAudioAndListen());
        Button stopPlayBtn = button("Stop", false);
        stopPlayBtn.setOnClickListener(v -> stopAudio());
        LinearLayout.LayoutParams a1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.2f);
        a1.topMargin = dp(10);
        audioButtons.addView(playBtn, a1);
        LinearLayout.LayoutParams a2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.8f);
        a2.topMargin = dp(10); a2.leftMargin = dp(10);
        audioButtons.addView(stopPlayBtn, a2);
        upCard.addView(audioButtons);
    }

    private void buildScanTab() {
        LinearLayout root = page(tabs[2]);
        addTitle(root, "Scan messages", "Hold checks old SMS in the inbox on this phone. Nothing leaves the phone.");

        LinearLayout c = card();
        root.addView(c, match(18));
        c.addView(smallCaps("HOW MANY MESSAGES", MUTED));
        scanField = label("", 15, TEXT);
        scanField.setBackground(box(PANEL2, LINE2, 12));
        scanField.setPadding(dp(14), dp(14), dp(14), dp(14));
        scanField.setMinHeight(dp(50));
        dropdown(scanField, SCAN_OPTIONS, 0, which -> scanScope = which);
        c.addView(scanField, match(8));
        scanBtn = button("Scan now", true);
        scanBtn.setOnClickListener(v -> startScan(false));
        c.addView(scanBtn, match(12));

        scanSummary = label("", 14, TEXT);
        scanSummary.setLineSpacing(dp(2), 1f);
        scanSummary.setVisibility(View.GONE);
        root.addView(scanSummary, match(14));
        scanList = new LinearLayout(this);
        scanList.setOrientation(LinearLayout.VERTICAL);
        root.addView(scanList, match(4));
    }

    private void buildSettingsTab() {
        LinearLayout root = page(tabs[3]);
        addTitle(root, "Settings", "Protection, permissions and limits of Hold Phone Guard.");

        LinearLayout prot = card();
        root.addView(prot, match(18));
        prot.addView(smallCaps("PROTECTION", MUTED));
        settingsSms = label("", 14.5f, TEXT);
        settingsSms.setLineSpacing(dp(2), 1f);
        prot.addView(settingsSms, match(8));
        Button permBtn = button("Enable SMS protection", true);
        permBtn.setOnClickListener(v -> requestSms());
        prot.addView(permBtn, match(12));
        settingsWatch = label("", 13.5f, MUTED);
        prot.addView(settingsWatch, match(10));

        LinearLayout perms = card();
        root.addView(perms, match(14));
        perms.addView(smallCaps("PERMISSIONS", MUTED));
        settingsPerm = label("", 13.5f, MUTED);
        settingsPerm.setLineSpacing(dp(3), 1f);
        perms.addView(settingsPerm, match(8));

        LinearLayout about = card();
        root.addView(about, match(14));
        about.addView(smallCaps("LIMITS", MUTED));
        TextView lim = label("Hold cannot hear the call line or check who is calling. A phone number can be faked. Hold signals when the words you speak on speaker look like a scam.\n\nThe audio file is played out loud on the phone. Hold listens with the microphone; it does not decode the file into text on its own.\n\nHold Phone Guard is a scam-word checker. It is not an antivirus app or a live call recorder.", 13, MUTED);
        lim.setLineSpacing(dp(3), 1f);
        about.addView(lim, match(8));

        LinearLayout meta = card();
        root.addView(meta, match(14));
        meta.addView(smallCaps("ABOUT", MUTED));
        TextView v = label("Hold Phone Guard 1.1\nSame rules as Hold's message checker.\nWorks offline. Does not send SMS, does not call anyone and does not upload your messages.", 13, MUTED);
        v.setLineSpacing(dp(3), 1f);
        meta.addView(v, match(8));
    }

    private void switchTab(int idx) {
        for (int i = 0; i < 4; i++) {
            tabs[i].setVisibility(i == idx ? View.VISIBLE : View.GONE);
            navDots[i].setVisibility(i == idx ? View.VISIBLE : View.INVISIBLE);
            navLabels[i].setTextColor(i == idx ? TEXT : MUTED);
            View cell = (View) navDots[i].getParent();
            cell.setBackground(box(i == idx ? BLUE_SOFT : Color.TRANSPARENT, 0, 12));
        }
    }

    private boolean smsOn() {
        return checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
            && checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED;
    }
    private boolean micOn() { return checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED; }
    private boolean phoneStateOn() { return checkSelfPermission(Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED; }
    private boolean notifOn() { return Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED; }
    private boolean watchPref() { return getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).getBoolean("call_watch", false); }

    private void requestSms() {
        if (smsOn()) { Toast.makeText(getApplicationContext(), "SMS protection is already on.", Toast.LENGTH_SHORT).show(); return; }
        Toast.makeText(getApplicationContext(), "Allow SMS and notifications.", Toast.LENGTH_SHORT).show();
        requestPermissions(new String[]{Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS, Manifest.permission.POST_NOTIFICATIONS}, REQ_SMS);
    }

    private void refreshStatus() {
        boolean sms = smsOn();
        boolean notif = notifOn();
        boolean watch = watchPref();

        headerChip.setText(sms ? "SMS ON" : "SMS OFF");
        headerChip.setTextColor(sms ? GREEN : MUTED);
        headerChip.setBackground(box(PANEL, sms ? LINE2 : LINE, 20));

        if (settingsSms != null) {
            StringBuilder sb = new StringBuilder();
            sb.append("SMS protection: ").append(sms ? "ON" : "OFF");
            sb.append("\nNotifications: ").append(notif ? "ON" : "OFF");
            if (sms && notif) sb.append("\nNew SMS is checked on this phone. A HOLD or CHECK SMS sends a notification. Normal OTP messages are not flagged.");
            else sb.append("\nTap the button below and allow SMS and notifications.");
            String last = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).getString("last_alert", "");
            if (!last.isEmpty()) sb.append("\nLast SMS: ").append(last.length() > 120 ? last.substring(0, 120) + "..." : last);
            settingsSms.setText(sb.toString());
            settingsPerm.setText("SMS: reads incoming SMS and old SMS in the inbox.\nMicrophone: listens only while you tap Start listening or Play and listen.\nPhone access: sees when a call starts while Call watch is on.\nNotifications: sends HOLD and CHECK alerts.\nHold works offline and does not send SMS, call anyone or upload your messages.");
            settingsWatch.setText("Call watch: " + (watch ? "ON" : "OFF") + "\nCall watch runs while a small notice stays in the status bar. Turn it off from the Calls tab.");
        }
        if (callWatchSwitch != null) {
            updatingUi = true;
            callWatchSwitch.setChecked(watch);
            updatingUi = false;
            callWatchStatus.setText(watch ? "On. Hold checks for calls on this phone." : "Off. Hold does not watch for calls.");
            callWatchStatus.setTextColor(watch ? GREEN : MUTED);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        refreshStatus();
        if (!receiverOn) {
            IntentFilter f = new IntentFilter(CallWatchService.ACTION_CALL_STARTED);
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(callStartedReceiver, f, Context.RECEIVER_NOT_EXPORTED);
            else registerReceiver(callStartedReceiver, f);
            receiverOn = true;
        }
    }
    @Override protected void onPause() {
        super.onPause();
        if (receiverOn) { try { unregisterReceiver(callStartedReceiver); } catch (Exception ignored) {} receiverOn = false; }
    }
    @Override protected void onDestroy() {
        stopListening();
        stopsAudioPlayback();
        super.onDestroy();
    }

    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
        refreshStatus();
        if (requestCode == REQ_SMS) {
            Toast.makeText(getApplicationContext(), smsOn() ? "SMS protection is ON." : "SMS permission was not allowed.", Toast.LENGTH_SHORT).show();
        } else if (requestCode == REQ_MIC) {
            if (granted) {
                if (pendingListen) { pendingListen = false; startListening(); }
                else if (pendingVoice) { pendingVoice = false; speakIntoMessage(); }
                else if (pendingPlayAudio) { pendingPlayAudio = false; playAudioAndListen(); }
            } else {
                pendingListen = false; pendingVoice = false; pendingPlayAudio = false;
                Toast.makeText(getApplicationContext(), "Microphone access is needed to listen.", Toast.LENGTH_SHORT).show();
            }
        } else if (requestCode == REQ_PHONE) {
            if (granted && pendingCallWatch) { pendingCallWatch = false; startCallWatch(); }
            else if (!granted) {
                pendingCallWatch = false;
                Toast.makeText(getApplicationContext(), "Phone access was not allowed. Call watch stays off.", Toast.LENGTH_SHORT).show();
            }
        } else if (requestCode == REQ_INBOX) {
            if (granted) startScan(true);
            else Toast.makeText(getApplicationContext(), "SMS permission is needed to scan the messages.", Toast.LENGTH_SHORT).show();
        }
    }

    private void startCallWatch() {
        getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putBoolean("call_watch", true).apply();
        Intent svc = new Intent(this, CallWatchService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(svc); else startService(svc);
        refreshStatus();
        Toast.makeText(getApplicationContext(), "Call watch is on. Hold will alert you when a call starts.", Toast.LENGTH_SHORT).show();
    }
    private void stopCallWatch() {
        getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putBoolean("call_watch", false).apply();
        stopService(new Intent(this, CallWatchService.class));
        refreshStatus();
        Toast.makeText(getApplicationContext(), "Call watch is off.", Toast.LENGTH_SHORT).show();
    }

    private void runCheck(boolean toast) {
        String text = messageInput.getText().toString();
        String kind = checkKind == 1 ? "call" : "sms";
        String phone = phoneInput.getText().toString();
        ScamText.Result r = ScamText.analyze(text, kind, phone);
        renderResult(checkResult, r);
        if (toast) Toast.makeText(getApplicationContext(), "Hold: " + r.verdict, Toast.LENGTH_SHORT).show();
    }

    private void renderResult(LinearLayout container, ScamText.Result r) {
        container.removeAllViews();
        int color = "HOLD".equals(r.verdict) ? RED : ("CHECK".equals(r.verdict) ? AMBER : GREEN);
        container.setBackground(box(PANEL, color, 16));
        container.setPadding(dp(16), dp(16), dp(16), dp(16));
        container.setVisibility(View.VISIBLE);

        TextView verdict = bold(r.verdict, 12.5f, color);
        verdict.setLetterSpacing(0.14f);
        container.addView(verdict);
        String head;
        if ("HOLD".equals(r.verdict)) head = "Scam signs found. Stop and check.";
        else if ("CHECK".equals(r.verdict)) head = "Check this before you act.";
        else head = "No known scam sign found.";
        container.addView(bold(head, 18, TEXT), match(6));
        if (r.callerNote != null && !r.callerNote.isEmpty()) {
            TextView cn = label(r.callerNote, 13, MUTED);
            cn.setLineSpacing(dp(2), 1f);
            container.addView(cn, match(8));
        }
        if (r.findings.isEmpty()) {
            TextView ok = label("This does not prove the message is safe. Never share a code, PIN or password.", 13.5f, MUTED);
            ok.setLineSpacing(dp(2), 1f);
            container.addView(ok, match(8));
        }
        for (ScamText.Finding f : r.findings) {
            View line = new View(this);
            line.setBackgroundColor(LINE);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1));
            lp.topMargin = dp(12); lp.bottomMargin = dp(12);
            container.addView(line, lp);
            TextView sev = bold(f.severity.toUpperCase(Locale.ROOT), 10.5f, "high".equals(f.severity) ? RED : AMBER);
            sev.setLetterSpacing(0.1f);
            container.addView(sev);
            container.addView(bold(f.title, 15, TEXT), match(4));
            TextView d = label(f.detail, 13.5f, MUTED);
            d.setLineSpacing(dp(2), 1f);
            container.addView(d, match(4));
            TextView a = label("Next step: " + f.advice, 13.5f, TEXT);
            a.setLineSpacing(dp(2), 1f);
            container.addView(a, match(6));
        }
        TextView ai = label("AI writing style check: " + aiLabel(r.aiStyle.level) + ". " + r.aiStyle.note, 12, MUTED);
        ai.setLineSpacing(dp(2), 1f);
        container.addView(ai, match(14));
    }

    private String aiLabel(String level) {
        if ("high".equals(level)) return "many style cues";
        if ("medium".equals(level)) return "some style cues";
        return "no strong style cues";
    }

    private void speakIntoMessage() {
        if (!micOn()) {
            pendingVoice = true;
            Toast.makeText(getApplicationContext(), "Allow the microphone so Android can type your words.", Toast.LENGTH_SHORT).show();
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_MIC);
            return;
        }
        Toast.makeText(getApplicationContext(), "Speak now.", Toast.LENGTH_SHORT).show();
        Intent i = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
        i.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
        i.putExtra(RecognizerIntent.EXTRA_LANGUAGE, Locale.getDefault().toString());
        i.putExtra(RecognizerIntent.EXTRA_PROMPT, "Speak the message or the call words");
        try { startActivityForResult(i, REQ_VOICE); }
        catch (Exception e) { Toast.makeText(getApplicationContext(), "Voice typing is not available on this phone. Paste the words instead.", Toast.LENGTH_LONG).show(); }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VOICE && resultCode == RESULT_OK && data != null) {
            ArrayList<String> matches = data.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS);
            if (matches != null && !matches.isEmpty()) {
                messageInput.setText(matches.get(0));
                runCheck(true);
            }
        } else if (requestCode == REQ_FILE_TEXT && resultCode == RESULT_OK && data != null && data.getData() != null) {
            loadTextFile(data.getData());
        } else if (requestCode == REQ_FILE_AUDIO && resultCode == RESULT_OK && data != null && data.getData() != null) {
            stopListening();
            stopsAudioPlayback();
            audioUri = data.getData();
            uploadName.setText("Audio file: " + displayName(audioUri));
            uploadName.setTextColor(TEXT);
            audioButtons.setVisibility(View.VISIBLE);
            listenStatus.setText("Recording ready. Tap Play and listen.");
        }
    }

    private String displayName(Uri uri) {
        String s = uri.getLastPathSegment();
        if (s == null) return "file";
        int slash = s.lastIndexOf('/');
        return slash >= 0 ? s.substring(slash + 1) : s;
    }

    private void loadTextFile(Uri uri) {
        Toast.makeText(getApplicationContext(), "Reading transcript...", Toast.LENGTH_SHORT).show();
        new Thread(() -> {
            final StringBuilder sb = new StringBuilder();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(getContentResolver().openInputStream(uri)))) {
                String line;
                while ((line = r.readLine()) != null && sb.length() < 60000) sb.append(line).append('\n');
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(getApplicationContext(), "Could not read that file. Choose a plain text file.", Toast.LENGTH_LONG).show());
                return;
            }
            final String text = sb.toString().trim();
            runOnUiThread(() -> {
                switchTab(1);
                stopListening();
                stopsAudioPlayback();
                audioButtons.setVisibility(View.GONE);
                uploadName.setText("Text file: " + displayName(uri));
                uploadName.setTextColor(TEXT);
                liveTranscript.setText(text.isEmpty() ? "(empty file)" : text);
                listenStatus.setText("Text transcript loaded. Hold checked the words.");
                ScamText.Result r = ScamText.analyze(text, "call", "");
                renderResult(liveResult, r);
                Toast.makeText(getApplicationContext(), "Hold: " + r.verdict, Toast.LENGTH_SHORT).show();
            });
        }).start();
    }

    private void startListening() {
        if (listening) return;
        if (!micOn()) {
            pendingListen = true;
            Toast.makeText(getApplicationContext(), "Allow the microphone so Hold can listen.", Toast.LENGTH_SHORT).show();
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_MIC);
            return;
        }
        listening = true;
        committed = "";
        lastAlarmVerdict = "";
        liveTranscript.setText("Listening...");
        listenStatus.setText("Listening. Put the call on speaker.");
        listenStatus.setTextColor(TEXT);
        listenBtn.setText("Stop listening");
        listenBtn.setBackground(box(PANEL2, LINE2, 12));
        listenBtn.setTextColor(TEXT);
        liveResult.setVisibility(View.GONE);
        ensureRecognizer();
        startRecognizer();
    }

    private void stopListening() {
        listening = false;
        handler.removeCallbacksAndMessages(null);
        if (recognizer != null) { try { recognizer.cancel(); } catch (Exception ignored) {} }
        if (listenBtn != null) {
            listenBtn.setText("Start listening on speaker");
            listenBtn.setBackground(box(BLUE, 0, 12));
            listenBtn.setTextColor(Color.WHITE);
        }
        if (listenStatus != null) listenStatus.setText("Stopped. Put the call on speaker, then tap Start listening.");
    }

    private void ensureRecognizer() {
        if (recognizer != null) return;
        recognizer = SpeechRecognizer.createSpeechRecognizer(this);
        recognizer.setRecognitionListener(new RecognitionListener() {
            @Override public void onReadyForSpeech(Bundle params) {}
            @Override public void onBeginningOfSpeech() {}
            @Override public void onRmsChanged(float rmsdB) {}
            @Override public void onBufferReceived(byte[] buffer) {}
            @Override public void onEndOfSpeech() {}
            @Override public void onEvent(int eventType, Bundle params) {}
            @Override public void onPartialResults(Bundle partialResults) {
                if (!listening) return;
                ArrayList<String> list = partialResults.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION);
                if (list != null && !list.isEmpty()) updateLive(committed + list.get(0));
            }
            @Override public void onResults(Bundle results) {
                if (!listening) return;
                ArrayList<String> list = results.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION);
                if (list != null && !list.isEmpty()) committed = committed + list.get(0) + ". ";
                updateLive(committed);
                handler.postDelayed(() -> { if (listening) startRecognizer(); }, 350);
            }
            @Override public void onError(int error) {
                if (!listening) return;
                if (error == SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS) {
                    stopListening();
                    Toast.makeText(getApplicationContext(), "Microphone permission is needed.", Toast.LENGTH_SHORT).show();
                    return;
                }
                long wait = 700;
                if (error == SpeechRecognizer.ERROR_RECOGNIZER_BUSY || error == SpeechRecognizer.ERROR_CLIENT || error == SpeechRecognizer.ERROR_AUDIO) {
                    wait = 900;
                    recreateRecognizer();
                } else if (error == SpeechRecognizer.ERROR_SPEECH_TIMEOUT || error == SpeechRecognizer.ERROR_NO_MATCH) {
                    wait = 300;
                }
                handler.postDelayed(() -> { if (listening) startRecognizer(); }, wait);
            }
        });
    }

    private void recreateRecognizer() {
        if (recognizer != null) { try { recognizer.destroy(); } catch (Exception ignored) {} }
        recognizer = null;
        ensureRecognizer();
    }

    private void startRecognizer() {
        if (!listening || recognizer == null) return;
        Intent i = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
        i.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
        i.putExtra(RecognizerIntent.EXTRA_LANGUAGE, Locale.getDefault().toString());
        i.putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true);
        i.putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 1);
        try { recognizer.startListening(i); }
        catch (Exception e) { handler.postDelayed(() -> { if (listening) startRecognizer(); }, 900); }
    }

    private void updateLive(String text) {
        String shown = text == null ? "" : text.trim();
        liveTranscript.setText(shown.isEmpty() ? "Listening..." : shown);
        if (shown.length() < 4) return;
        ScamText.Result r = ScamText.analyze(shown, "call", "");
        renderResult(liveResult, r);
        if ("HOLD".equals(r.verdict) && !"HOLD".equals(lastAlarmVerdict)) {
            Toast.makeText(getApplicationContext(), "HOLD: possible scam words. Stop and check.", Toast.LENGTH_LONG).show();
        }
        lastAlarmVerdict = r.verdict;
    }

    private void pickFile(String mime, int req) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        try { startActivityForResult(i, req); }
        catch (Exception e) { Toast.makeText(getApplicationContext(), "No file picker found on this phone.", Toast.LENGTH_LONG).show(); }
    }

    private void playAudioAndListen() {
        if (audioUri == null) {
            Toast.makeText(getApplicationContext(), "Choose an audio recording first.", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!micOn()) {
            pendingPlayAudio = true;
            Toast.makeText(getApplicationContext(), "Allow the microphone so Hold can listen to the recording.", Toast.LENGTH_SHORT).show();
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_MIC);
            return;
        }
        stopsAudioPlayback();
        try {
            player = new MediaPlayer();
            player.setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build());
            player.setDataSource(this, audioUri);
            player.prepare();
            player.setVolume(1f, 1f);
            player.setOnCompletionListener(mp -> {
                stopListening();
                listenStatus.setText("Recording finished. Hold checked the words above.");
                stopsAudioPlayback();
            });
            player.start();
        } catch (Exception e) {
            stopsAudioPlayback();
            Toast.makeText(getApplicationContext(), "Could not play that recording. Try a different file.", Toast.LENGTH_LONG).show();
            return;
        }
        startListening();
        listenStatus.setText("Playing the recording out loud and listening. Turn the volume up and keep the phone near you.");
    }

    private void stopsAudioPlayback() {
        if (player != null) { try { player.release(); } catch (Exception ignored) {} player = null; }
    }

    private void stopAudio() {
        stopsAudioPlayback();
        if (listening) stopListening();
        listenStatus.setText("Playback stopped.");
    }

    private void startScan(boolean permissionReady) {
        if (!permissionReady && checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            pendingScan = true;
            Toast.makeText(getApplicationContext(), "Allow SMS access to scan the inbox.", Toast.LENGTH_SHORT).show();
            requestPermissions(new String[]{Manifest.permission.READ_SMS}, REQ_INBOX);
            return;
        }
        final int scope = scanScope;
        scanBtn.setEnabled(false);
        scanBtn.setText("Scanning...");
        scanSummary.setVisibility(View.VISIBLE);
        scanSummary.setTextColor(MUTED);
        scanSummary.setText("Hold is checking your messages on this phone...");
        scanList.removeAllViews();
        new Thread(() -> {
            int total = 0, hold = 0, check = 0;
            List<String> flagged = new ArrayList<>();
            String selection = null; String[] args = null; String sort = "date DESC"; String limit = null;
            if (scope == 0) limit = "30";
            else if (scope == 1) limit = "100";
            else if (scope == 2) {
                selection = "date>=?";
                args = new String[]{String.valueOf(System.currentTimeMillis() - 7L * 24 * 3600 * 1000)};
            }
            try (Cursor c = getContentResolver().query(Uri.parse("content://sms/inbox"), new String[]{"address", "body", "date"}, selection, args, sort)) {
                if (c != null) {
                    while (c.moveToNext() && (limit == null || total < Integer.parseInt(limit))) {
                        total++;
                        String address = c.getString(0) == null ? "Unknown sender" : c.getString(0);
                        String body = c.getString(1) == null ? "" : c.getString(1);
                        if (body.trim().isEmpty()) continue;
                        ScamText.Result r = ScamText.analyze(body, "sms", address);
                        if ("HOLD".equals(r.verdict) || "CHECK".equals(r.verdict)) {
                            if ("HOLD".equals(r.verdict)) hold++; else check++;
                            if (flagged.size() < 60) {
                                String snippet = body.length() > 140 ? body.substring(0, 140) + "..." : body;
                                flagged.add(r.verdict + "\n" + address + "\n" + snippet);
                            }
                        }
                    }
                }
            } catch (Exception e) {
                runOnUiThread(() -> {
                    scanBtn.setEnabled(true); scanBtn.setText("Scan now");
                    scanSummary.setTextColor(AMBER);
                    scanSummary.setText("Could not read the SMS inbox. Check SMS permission in Settings.");
                });
                return;
            }
            final int t = total, h = hold, ck = check;
            final List<String> list = flagged;
            runOnUiThread(() -> {
                scanBtn.setEnabled(true); scanBtn.setText("Scan now");
                int color = h > 0 ? RED : (ck > 0 ? AMBER : GREEN);
                scanSummary.setTextColor(color);
                String scopeName = SCAN_OPTIONS[scope].toLowerCase(Locale.ROOT);
                scanSummary.setText("Checked " + t + " messages (" + scopeName + ").\n" + h + " HOLD, " + ck + " CHECK. " + (t - h - ck) + " clear.");
                if (list.isEmpty()) {
                    scanList.addView(label("No known scam sign found in these messages.", 13.5f, MUTED));
                } else {
                    for (String item : list) {
                        LinearLayout row = new LinearLayout(this);
                        row.setOrientation(LinearLayout.VERTICAL);
                        String[] lines = item.split("\n", -1);
                        int verdictColor = "HOLD".equals(lines[0]) ? RED : AMBER;
                        row.setBackground(box(PANEL, verdictColor, 14));
                        row.setPadding(dp(14), dp(12), dp(14), dp(12));
                        TextView v = bold(lines[0], 11.5f, verdictColor);
                        v.setLetterSpacing(0.12f);
                        row.addView(v);
                        row.addView(bold(lines.length > 1 ? lines[1] : "", 13, MUTED), match(4));
                        TextView body = label(lines.length > 2 ? lines[2] : "", 13.5f, TEXT);
                        body.setLineSpacing(dp(2), 1f);
                        row.addView(body, match(4));
                        scanList.addView(row, match(10));
                    }
                }
                Toast.makeText(getApplicationContext(), "Scan done: " + h + " HOLD, " + ck + " CHECK.", Toast.LENGTH_SHORT).show();
            });
        }).start();
    }

    private void handleIntent(Intent intent) {
        if (intent == null) return;
        String text = intent.getStringExtra("text");
        if (text != null && !text.trim().isEmpty()) {
            switchTab(0);
            if ("call".equalsIgnoreCase(intent.getStringExtra("kind"))) { checkKind = 1; kindField.setText(KIND_OPTIONS[1] + "   \u25BE"); kindField.setTag(1); }
            else { checkKind = 0; kindField.setText(KIND_OPTIONS[0] + "   \u25BE"); kindField.setTag(0); }
            String phone = intent.getStringExtra("phone");
            phoneInput.setText(phone == null ? "" : phone);
            messageInput.setText(text);
            runCheck(false);
            return;
        }
        if (intent.getBooleanExtra("live_call", false)) {
            switchTab(1);
            String phone = intent.getStringExtra("phone");
            if (phone != null && !phone.isEmpty()) Toast.makeText(getApplicationContext(), "Call from " + phone + ". Put it on speaker.", Toast.LENGTH_LONG).show();
            if (!listening) startListening();
        }
    }
    @Override protected void onNewIntent(Intent intent) { super.onNewIntent(intent); setIntent(intent); handleIntent(intent); }
}
