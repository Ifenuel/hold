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
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.media.AudioAttributes;
import android.media.MediaPlayer;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.speech.RecognitionListener;
import android.speech.RecognizerIntent;
import android.speech.SpeechRecognizer;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Calendar;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.IntConsumer;

public class MainActivity extends Activity {
    private static final int REQ_SMS = 1, REQ_MIC = 2, REQ_PHONE = 3, REQ_INBOX = 4, REQ_NOTIF = 5, REQ_VOICE = 100, REQ_FILE_TEXT = 201, REQ_FILE_AUDIO = 202, REQ_PDF = 301;
    private static final int PAGE_SIZE = 15;

    private static final int BG = Color.parseColor("#060B1A"), PANEL = Color.parseColor("#0D1A33"),
        PANEL2 = Color.parseColor("#132445"), LINE = Color.parseColor("#1E3A6E"), LINE2 = Color.parseColor("#2C4F94"),
        TEXT = Color.parseColor("#F4F8FF"), MUTED = Color.parseColor("#93A7C9"), FAINT = Color.parseColor("#6C82A8"),
        BLUE = Color.parseColor("#2B63FF"), BLUE_D = Color.parseColor("#1638A8"), BLUE_SOFT = Color.parseColor("#152A5C"),
        CYAN = Color.parseColor("#5CB8FF"),
        RED = Color.parseColor("#FF5A66"), RED_BG = Color.parseColor("#3A1622"),
        AMBER = Color.parseColor("#F5B942"), AMBER_BG = Color.parseColor("#3A2C12"),
        GREEN = Color.parseColor("#27D99A"), GREEN_BG = Color.parseColor("#0E352E"),
        PURPLE = Color.parseColor("#9B8CFF"), PURPLE_BG = Color.parseColor("#241F4D");

    private static final String[] KIND_OPTIONS = {"SMS or chat message", "Call transcript", "Web link"};
    private static final String[] SCAN_OPTIONS = {"Last 30 messages", "Last 100 messages", "Last 7 days", "All inbox messages"};

    private FrameLayout contentFrame;
    private final java.util.HashMap<String, View> pages = new java.util.HashMap<>();
    private String current = "home";

    private final ImageView[] navIcons = new ImageView[5];
    private final TextView[] navLabels = new TextView[5];
    private static final String[] TAB_KEYS = {"home", "activity", "scan", "reports", "settings"};
    private static final int[] TAB_ICONS = {R.drawable.ic_home, R.drawable.ic_activity, R.drawable.ic_shield, R.drawable.ic_report, R.drawable.ic_settings};

    // Home
    private TextView bannerTitle, bannerSub, statReview, statHigh, statClear;
    private LinearLayout homeActivity;
    // Protection
    private Switch smsSwitch, callSwitchP;
    private LinearLayout protList;
    private int protFilter = 0;
    private TextView[] protChips = new TextView[3];
    // Activity
    private LinearLayout activityList;
    private TextView[] actChips = new TextView[4];
    private int activityFilter = 0;
    private String activityVerdict = "";
    private int activityPage = 0;
    // Notifications
    private LinearLayout notifRoot;
    private int notifPage = 0;
    // Email Guard
    private EditText emailAddr, emailPass, emailServer;
    private TextView emailStatus;
    private LinearLayout emailRoot;
    private boolean emailBusy = false;
    // Scan
    private RadarView radar;
    private TextView scanPhase, scanPhaseSub, scanField, scanSummary, scanSubNote;
    private LinearLayout scanList;
    private Button scanBtn;
    private final View[] checkIcons = new View[4];
    private int scanScope = 0;
    private int scanGen = 0;
    private boolean scanning = false;
    private int scanPage = 0;
    // Check form
    private int checkKind = 0;
    private TextView kindField;
    private EditText phoneInput, messageInput;
    private LinearLayout checkResult;
    // Web Guard
    private EditText webInput;
    private LinearLayout webResult, webRecent;
    private TextView webStatus;
    private Button webToggle;
    // Calls
    private Switch callWatchSwitch;
    private TextView callWatchStatus, listenStatus, liveTranscript, uploadName;
    private Button listenBtn;
    private LinearLayout liveResult, audioButtons;
    private Uri audioUri;
    // Info page
    private LinearLayout infoRoot;
    private TextView infoBackTitle;
    // Alert page
    private LinearLayout alertRoot;

    // Data
    private final List<Item> items = new ArrayList<>();
    private int lastTotal = 0, lastHold = 0, lastCheck = 0, lastClear = 0;
    private long lastScanAt = 0;
    private int scansRun = 0;
    private JSONArray lastClues = new JSONArray();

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
            if (intent != null && SmsReceiver.ACTION_NEW_ALERT.equals(intent.getAction())) {
                checkPendingAlert();
                if ("notifs".equals(current)) renderNotifications();
                return;
            }
            switchPage("calls");
            if (!listening && micOn()) startListening();
        }
    };

    static class Item {
        String verdict = "CHECK", sender = "", body = "", reason = "", kind = "sms";
        long time = System.currentTimeMillis();
        int notifId = 0;
    }

    private int dp(float v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    private GradientDrawable box(int fill, int stroke, float radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        if (stroke != 0) g.setStroke(dp(1), stroke);
        g.setCornerRadius(dp(radius));
        return g;
    }

    private GradientDrawable grad(int top, int bottom, int stroke, float radius) {
        GradientDrawable g = new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, new int[]{top, bottom});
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

    private TextView caps(String s, int color) {
        TextView t = label(s, 10.5f, color);
        t.setLetterSpacing(0.14f);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    private ImageView icon(int res, int sizeDp, int tint) {
        ImageView iv = new ImageView(this);
        iv.setImageResource(res);
        iv.setColorFilter(tint);
        iv.setLayoutParams(new FrameLayout.LayoutParams(dp(sizeDp), dp(sizeDp), Gravity.CENTER));
        return iv;
    }

    private FrameLayout badge(int res, int sizeDp, int bg, int tint) {
        FrameLayout f = new FrameLayout(this);
        f.setBackground(box(bg, 0, 14));
        f.addView(icon(res, Math.round(sizeDp * 0.52f), tint));
        f.setLayoutParams(new LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp)));
        return f;
    }

    private TextView dot(int color) {
        TextView d = new TextView(this);
        d.setBackground(box(color, 0, 5));
        d.setLayoutParams(new LinearLayout.LayoutParams(dp(8), dp(8)));
        return d;
    }

    private Button primary(String text) {
        Button b = new Button(this);
        b.setText(text); b.setAllCaps(false); b.setTextSize(15.5f);
        b.setTextColor(Color.WHITE);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setBackground(grad(BLUE, BLUE_D, 0, 16));
        b.setPadding(dp(14), dp(13), dp(14), dp(13));
        b.setMinHeight(dp(52));
        b.setStateListAnimator(null);
        b.setElevation(dp(6));
        return b;
    }

    private Button ghost(String text) {
        Button b = new Button(this);
        b.setText(text); b.setAllCaps(false); b.setTextSize(14.5f);
        b.setTextColor(TEXT);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setBackground(box(PANEL2, LINE2, 14));
        b.setPadding(dp(12), dp(11), dp(12), dp(11));
        b.setMinHeight(dp(48));
        b.setStateListAnimator(null);
        return b;
    }

    private LinearLayout.LayoutParams lp(int w, int h) { return new LinearLayout.LayoutParams(w, h); }
    private LinearLayout.LayoutParams match(int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(top);
        return p;
    }
    private LinearLayout.LayoutParams weight(float w, int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, w);
        p.topMargin = dp(top);
        return p;
    }

    private LinearLayout card(int fill, int stroke, int radius, int pad) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(box(fill, stroke, radius));
        c.setPadding(dp(pad), dp(pad), dp(pad), dp(pad));
        return c;
    }

    private EditText input(String hint, boolean multiline) {
        EditText e = new EditText(this);
        e.setHint(hint); e.setHintTextColor(FAINT); e.setTextColor(TEXT); e.setTextSize(15);
        e.setBackground(box(PANEL2, LINE2, 14));
        e.setPadding(dp(14), dp(13), dp(14), dp(13));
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
            int cur = field.getTag() instanceof Integer ? (Integer) field.getTag() : 0;
            AlertDialog.Builder b = new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_Material_Dialog_Alert);
            b.setTitle("Choose one");
            b.setSingleChoiceItems(options, cur, (d, which) -> {
                field.setTag(which);
                field.setText(options[which] + "   \u25BE");
                d.dismiss();
                onPick.accept(which);
            });
            AlertDialog d = b.show();
            d.getWindow().setBackgroundDrawable(box(PANEL, LINE2, 18));
        });
        return field;
    }

    private ScrollView pageScroll() {
        ScrollView s = new ScrollView(this);
        s.setBackgroundColor(BG);
        s.setFillViewport(true);
        s.setLayoutParams(new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        s.setVisibility(View.GONE);
        s.setClipToPadding(false);
        s.setVerticalScrollBarEnabled(false);
        return s;
    }

    private LinearLayout pageRoot(ScrollView s) {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(18), dp(18), dp(110));
        s.addView(root);
        return root;
    }

    private void addPage(String key, ScrollView s) {
        pages.put(key, s);
        contentFrame.addView(s);
    }

    private void switchPage(String key) {
        current = key;
        for (String k : pages.keySet()) pages.get(k).setVisibility(k.equals(key) ? View.VISIBLE : View.GONE);
        if (pages.get(key) instanceof ScrollView) ((ScrollView) pages.get(key)).scrollTo(0, 0);
        for (int i = 0; i < TAB_KEYS.length; i++) {
            if (navIcons[i] == null || navLabels[i] == null) continue;
            boolean on = TAB_KEYS[i].equals(key);
            navIcons[i].setColorFilter(on ? CYAN : FAINT);
            navLabels[i].setTextColor(on ? CYAN : FAINT);
            navLabels[i].setTypeface(Typeface.create("sans-serif-medium", on ? Typeface.BOLD : Typeface.NORMAL));
        }
        if (key.equals("home")) refreshHome();
        if (key.equals("activity")) renderActivity();
        if (key.equals("reports")) renderReports();
        if (key.equals("protection")) renderProtection();
        if (key.equals("notifs")) renderNotifications();
        if (key.equals("email")) renderEmail();
        if (key.equals("web")) renderWeb();
    }

    private LinearLayout headerRow(String title, String backTo) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout back = new FrameLayout(this);
        back.setBackground(box(PANEL, LINE, 14));
        back.addView(icon(R.drawable.ic_chevron, 22, TEXT));
        back.getChildAt(0).setRotation(180);
        back.setLayoutParams(new LinearLayout.LayoutParams(dp(42), dp(42)));
        if (backTo != null) back.setOnClickListener(v -> switchPage(backTo));
        row.addView(back);
        TextView t = bold(title, 19, TEXT);
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tp.leftMargin = dp(12);
        row.addView(t, tp);
        return row;
    }

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(Color.parseColor("#081226"));
        CallWatchService.createChannels(this);
        SmsReceiver.ensureChannel(this);
        loadData();

        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(BG);
        screen.setFitsSystemWindows(true);
        screen.setClipChildren(false);

        contentFrame = new FrameLayout(this);
        contentFrame.setBackgroundColor(BG);
        screen.addView(contentFrame, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        buildHome();
        buildActivity();
        buildScan();
        buildReports();
        buildSettings();
        buildProtection();
        buildCalls();
        buildCheck();
        buildAlertPage();
        buildInfoPage();
        buildNotifications();
        buildEmail();
        buildWeb();

        // Bottom navigation
        FrameLayout bar = new FrameLayout(this);
        bar.setBackgroundColor(Color.parseColor("#081226"));
        bar.setClipChildren(false);
        View barLine = new View(this);
        barLine.setBackgroundColor(LINE);
        FrameLayout.LayoutParams blp = new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, dp(1));
        bar.addView(barLine, blp);

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout.LayoutParams navLp = new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, dp(74));
        bar.addView(nav, navLp);
        int[] order = {0, 1, -1, 3, 4};
        String[] labels = {"Home", "Activity", "", "Reports", "Settings"};
        for (int i = 0; i < order.length; i++) {
            final int idx = order[i];
            LinearLayout cell = new LinearLayout(this);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER);
            cell.setMinimumHeight(dp(60));
            if (idx >= 0) {
                ImageView iv = icon(TAB_ICONS[idx], 23, FAINT);
                iv.setLayoutParams(new LinearLayout.LayoutParams(dp(23), dp(23)));
                cell.addView(iv);
                TextView tv = label(labels[i], 10.5f, FAINT);
                LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                tlp.topMargin = dp(4);
                cell.addView(tv, tlp);
                navIcons[idx] = iv;
                navLabels[idx] = tv;
                cell.setOnClickListener(v -> switchPage(TAB_KEYS[idx]));
            }
            nav.addView(cell, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f));
        }
        screen.addView(bar, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(76)));

        FrameLayout scanFab = new FrameLayout(this);
        scanFab.setBackgroundResource(R.drawable.bg_shield_circle);
        scanFab.addView(icon(R.drawable.ic_shield, 30, Color.WHITE));
        scanFab.setElevation(dp(10));
        scanFab.setClickable(true);
        scanFab.setOnClickListener(v -> switchPage("scan"));
        FrameLayout.LayoutParams fabLp = new FrameLayout.LayoutParams(dp(62), dp(62), Gravity.CENTER_HORIZONTAL | Gravity.TOP);
        fabLp.topMargin = dp(-14);
        bar.addView(scanFab, fabLp);

        setContentView(screen);
        screen.setClipChildren(false);
        switchPage("home");
        handleIntent(getIntent());
    }

    // ---------- HOME ----------
    private void buildHome() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout logo = new FrameLayout(this);
        logo.setBackground(box(BLUE, 0, 12));
        logo.addView(icon(R.drawable.ic_shield, 24, Color.WHITE));
        TextView lh = bold("H", 11, Color.WHITE);
        lh.setGravity(Gravity.CENTER);
        logo.addView(lh, new FrameLayout.LayoutParams(dp(24), dp(24), Gravity.CENTER));
        top.addView(logo, lp(dp(40), dp(40)));
        LinearLayout brandBox = new LinearLayout(this);
        brandBox.setOrientation(LinearLayout.VERTICAL);
        TextView brand = bold("HOLD", 18, TEXT);
        brand.setLetterSpacing(0.12f);
        brandBox.addView(brand);
        TextView brandSub = label("DIGITAL PROTECTION", 8.5f, MUTED);
        brandSub.setLetterSpacing(0.18f);
        brandBox.addView(brandSub);
        LinearLayout.LayoutParams bbp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        bbp.leftMargin = dp(10);
        top.addView(brandBox, bbp);
        FrameLayout bell = new FrameLayout(this);
        bell.setBackground(box(PANEL, LINE, 14));
        bell.addView(icon(R.drawable.ic_bell, 20, MUTED));
        bell.setLayoutParams(lp(dp(42), dp(42)));
        bell.setOnClickListener(v -> { notifPage = 0; switchPage("notifs"); });
        top.addView(bell);
        root.addView(top);

        TextView greet = bold(greeting() + " \ud83d\udc4b", 25, TEXT);
        root.addView(greet, match(22));
        TextView sub = label("Your security overview", 13.5f, MUTED);
        root.addView(sub, match(4));

        // Protection banner
        LinearLayout banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.HORIZONTAL);
        banner.setGravity(Gravity.CENTER_VERTICAL);
        banner.setPadding(dp(14), dp(14), dp(12), dp(14));
        banner.setBackground(grad(Color.parseColor("#164238"), Color.parseColor("#0B2428"), Color.parseColor("#1F8F72"), 18));
        banner.setClickable(true);
        banner.setOnClickListener(v -> { if (smsOn() && !notifOn()) requestSms(); else switchPage("protection"); });
        FrameLayout bIcon = new FrameLayout(this);
        bIcon.setBackground(box(Color.parseColor("#154B3E"), 0, 12));
        bIcon.addView(icon(R.drawable.ic_shield_check, 26, GREEN));
        banner.addView(bIcon, lp(dp(44), dp(44)));
        LinearLayout bText = new LinearLayout(this);
        bText.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams btlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        btlp.leftMargin = dp(12);
        bannerTitle = bold("You're Protected", 16, TEXT);
        bannerSub = label("SMS Guard is active", 12, Color.parseColor("#9FDCC9"));
        bText.addView(bannerTitle);
        bText.addView(bannerSub, match(2));
        banner.addView(bText, btlp);
        ImageView bChev = icon(R.drawable.ic_chevron, 20, Color.parseColor("#9FDCC9"));
        banner.addView(bChev);
        root.addView(banner, match(18));

        // Stats row
        LinearLayout stats = new LinearLayout(this);
        stats.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(stats, match(14));
        String[] stLabels = {"Needs Review", "High Risk", "Clear"};
        int[] stIcons = {R.drawable.ic_warning, R.drawable.ic_warning, R.drawable.ic_shield_check};
        int[] stBg = {AMBER_BG, RED_BG, GREEN_BG};
        int[] stTint = {AMBER, RED, GREEN};
        for (int i = 0; i < 3; i++) {
            LinearLayout tile = card(PANEL, LINE, 16, 10);
            tile.setGravity(Gravity.CENTER_HORIZONTAL);
            FrameLayout ic = new FrameLayout(this);
            ic.setBackground(box(stBg[i], 0, 12));
            ic.addView(icon(stIcons[i], 20, stTint[i]));
            tile.addView(ic, lp(dp(36), dp(36)));
            TextView num = bold("0", 21, TEXT);
            num.setGravity(Gravity.CENTER);
            tile.addView(num, match(8));
            TextView lab = label(stLabels[i], 10.5f, MUTED);
            lab.setGravity(Gravity.CENTER);
            tile.addView(lab, match(2));
            if (i == 0) statReview = num;
            if (i == 1) statHigh = num;
            if (i == 2) statClear = num;
            final int which = i;
            tile.setClickable(true);
            tile.setOnClickListener(v -> {
                activityFilter = 0;
                activityVerdict = which == 0 ? "CHECK" : which == 1 ? "HOLD" : "OK";
                activityPage = 0;
                switchPage("activity");
            });
            LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) tp.leftMargin = dp(10);
            stats.addView(tile, tp);
        }

        // Your Protection heading
        LinearLayout head1 = new LinearLayout(this);
        head1.setOrientation(LinearLayout.HORIZONTAL);
        head1.setGravity(Gravity.CENTER_VERTICAL);
        TextView h1 = bold("Your Protection", 17, TEXT);
        head1.addView(h1, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView seeAll = bold("See all", 12.5f, CYAN);
        seeAll.setOnClickListener(v -> switchPage("protection"));
        head1.addView(seeAll);
        root.addView(head1, match(24));

        LinearLayout grid = new LinearLayout(this);
        grid.setOrientation(LinearLayout.VERTICAL);
        root.addView(grid, match(10));
        grid.addView(protectionPair(0, "SMS Guard", "Checks new and old SMS", R.drawable.ic_chat, "sms"));
        grid.addView(protectionPair(1, "Call Guard", "Watches calls on this phone", R.drawable.ic_phone, "call"));
        grid.addView(protectionPair(2, "Email Guard", "Phishing checks for email", R.drawable.ic_mail, "email"));
        grid.addView(protectionPair(3, "Web Guard", "Protects your browsing", R.drawable.ic_globe, "web"));

        // Recent activity
        LinearLayout head2 = new LinearLayout(this);
        head2.setOrientation(LinearLayout.HORIZONTAL);
        head2.setGravity(Gravity.CENTER_VERTICAL);
        TextView h2 = bold("Recent Activity", 17, TEXT);
        head2.addView(h2, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView viewAll = bold("View all  \u2192", 12.5f, CYAN);
        viewAll.setOnClickListener(v -> switchPage("activity"));
        head2.addView(viewAll);
        root.addView(head2, match(24));

        homeActivity = new LinearLayout(this);
        homeActivity.setOrientation(LinearLayout.VERTICAL);
        root.addView(homeActivity, match(10));

        addPage("home", s);
    }

    private LinearLayout protectionPair(int index, String title, String sub, int ic, String key) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rp.bottomMargin = dp(10);
        row.setLayoutParams(rp);
        for (int j = 0; j < 2; j++) {
            int idx = index * 2 + j;
            if (idx > 3) break;
            LinearLayout c = card(PANEL, LINE, 16, 12);
            c.setClickable(true);
            c.setOnClickListener(v -> { String k = pairKey(idx); switchPage("calls".equals(k) ? "calls" : "email".equals(k) ? "email" : "web".equals(k) ? "web" : "protection"); });
            FrameLayout icBox = new FrameLayout(this);
            icBox.setBackground(box(BLUE_SOFT, 0, 12));
            icBox.addView(icon(pairIcon(idx), 22, CYAN));
            c.addView(icBox, lp(dp(38), dp(38)));
            c.addView(bold(pairTitle(idx), 13.5f, TEXT), match(10));
            LinearLayout status = new LinearLayout(this);
            status.setOrientation(LinearLayout.HORIZONTAL);
            status.setGravity(Gravity.CENTER_VERTICAL);
            LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            sp.topMargin = dp(6);
            TextView d = new TextView(this);
            d.setBackground(box(pairColor(idx), 0, 5));
            LinearLayout.LayoutParams dpar = new LinearLayout.LayoutParams(dp(7), dp(7));
            status.addView(d, dpar);
            TextView st = label(pairStatus(idx), 11, pairColor(idx));
            LinearLayout.LayoutParams stp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            stp.leftMargin = dp(6);
            status.addView(st, stp);
            c.addView(status, sp);
            LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            if (j == 1) cp.leftMargin = dp(10);
            row.addView(c, cp);
        }
        return row;
    }
    private String pairKey(int i) { return i == 0 ? "sms" : i == 1 ? "call" : i == 2 ? "email" : "web"; }
    private int pairIcon(int i) { return i == 0 ? R.drawable.ic_chat : i == 1 ? R.drawable.ic_phone : i == 2 ? R.drawable.ic_mail : R.drawable.ic_globe; }
    private String pairTitle(int i) { return i == 0 ? "SMS Guard" : i == 1 ? "Call Guard" : i == 2 ? "Email Guard" : "Web Guard"; }
    private String pairStatus(int i) {
        if (i == 0) return smsOn() ? "Active" : "Not connected";
        if (i == 1) return watchPref() ? "Active" : "Ready";
        if (i == 2) return emailConnected() ? "Connected" : "Not connected";
        return WebGuardService.isEnabled(this) ? "Active" : "Ready";
    }
    private int pairColor(int i) {
        if (i == 0) return smsOn() ? GREEN : AMBER;
        if (i == 1) return watchPref() ? GREEN : AMBER;
        if (i == 2) return emailConnected() ? GREEN : AMBER;
        return WebGuardService.isEnabled(this) ? GREEN : AMBER;
    }

    private String greeting() {
        int h = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
        if (h < 12) return "Good morning";
        if (h < 17) return "Good afternoon";
        return "Good evening";
    }

    private void refreshHome() {
        if (bannerTitle == null) return;
        boolean sms = smsOn();
        bannerTitle.setText(sms ? (notifOn() ? "You're Protected" : "Alerts are off") : "Protection is off");
        if (sms && !notifOn()) bannerSub.setText("SMS Guard is active. Tap to turn on alerts");
        else bannerSub.setText(sms ? "SMS Guard is active" : "Tap to turn on SMS Guard");
        statReview.setText(String.valueOf(lastCheck));
        statHigh.setText(String.valueOf(lastHold));
        statClear.setText(String.valueOf(lastClear));
        homeActivity.removeAllViews();
        int shown = 0;
        for (Item it : items) {
            if (shown >= 3) break;
            homeActivity.addView(activityRow(it, false), match(8));
            shown++;
        }
        if (shown == 0) {
            LinearLayout c = card(PANEL, LINE, 16, 14);
            c.addView(bold("No activity yet", 14, TEXT));
            TextView p = label("Tap the blue shield below to scan your messages.", 12.5f, MUTED);
            c.addView(p, match(4));
            homeActivity.addView(c);
        }
    }

    private LinearLayout activityRow(Item it, boolean withTime) {
        LinearLayout row = card(PANEL, LINE, 16, 12);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setClickable(true);
        row.setOnClickListener(v -> showAlert(it));
        int color = "HOLD".equals(it.verdict) ? RED : "CHECK".equals(it.verdict) ? AMBER : GREEN;
        int bg = "HOLD".equals(it.verdict) ? RED_BG : "CHECK".equals(it.verdict) ? AMBER_BG : GREEN_BG;
        int ic = "OK".equals(it.verdict) ? R.drawable.ic_shield_check : R.drawable.ic_warning;
        row.addView(badge(ic, 38, bg, color));
        LinearLayout txt = new LinearLayout(this);
        txt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tlp.leftMargin = dp(12);
        String title;
        if ("HOLD".equals(it.verdict)) title = "High risk message detected";
        else if ("CHECK".equals(it.verdict)) title = "Check this message";
        else title = "Message looks clear";
        if ("call".equals(it.kind) && !"OK".equals(it.verdict)) title = "HOLD".equals(it.verdict) ? "Scam words in call" : "Check the call words";
        if ("email".equals(it.kind)) title = "HOLD".equals(it.verdict) ? "High risk email detected" : "CHECK".equals(it.verdict) ? "Check this email" : "Email looks clear";
        txt.addView(bold(title, 14, TEXT));
        String sub = (it.reason == null || it.reason.isEmpty()) ? (it.sender.isEmpty() ? "No strong clue found" : it.sender) : it.reason;
        TextView st = label(sub, 11.5f, MUTED);
        st.setMaxLines(1);
        st.setEllipsize(android.text.TextUtils.TruncateAt.END);
        txt.addView(st, match(2));
        row.addView(txt, tlp);
        TextView tm = label(shortTime(it.time), 10.5f, FAINT);
        row.addView(tm);
        return row;
    }

    private String shortTime(long t) {
        Calendar c = Calendar.getInstance();
        c.setTimeInMillis(t);
        int h = c.get(Calendar.HOUR); if (h == 0) h = 12;
        String ap = c.get(Calendar.AM_PM) == Calendar.AM ? "AM" : "PM";
        int min = c.get(Calendar.MINUTE);
        return h + ":" + (min < 10 ? "0" : "") + min + " " + ap;
    }

    // ---------- ACTIVITY ----------
    private void buildActivity() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(bold("Activity", 25, TEXT));
        root.addView(label("Every message and call that Hold flagged.", 13.5f, MUTED), match(4));
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(chips, match(16));
        String[] names = {"All", "SMS", "Calls", "Emails"};
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            TextView c = bold(names[i], 12.5f, MUTED);
            c.setGravity(Gravity.CENTER);
            c.setPadding(dp(14), dp(9), dp(14), dp(9));
            c.setBackground(box(PANEL, LINE, 18));
            c.setOnClickListener(v -> { activityFilter = idx; activityPage = 0; renderActivity(); });
            actChips[i] = c;
            LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            if (i > 0) cp.leftMargin = dp(8);
            chips.addView(c, cp);
        }
        activityList = new LinearLayout(this);
        activityList.setOrientation(LinearLayout.VERTICAL);
        root.addView(activityList, match(16));
        addPage("activity", s);
    }

    private void renderActivity() {
        if (activityList == null) return;
        for (int i = 0; i < 4; i++) {
            boolean on = i == activityFilter;
            actChips[i].setTextColor(on ? Color.WHITE : MUTED);
            actChips[i].setBackground(grad(on ? BLUE : PANEL, on ? BLUE_D : PANEL, on ? 0 : LINE, 18));
        }
        activityList.removeAllViews();
        List<Item> shownItems = new ArrayList<>();
        for (Item it : items) {
            if (activityFilter == 1 && !"sms".equals(it.kind)) continue;
            if (activityFilter == 2 && !"call".equals(it.kind)) continue;
            if (activityFilter == 3 && !"email".equals(it.kind)) continue;
            if (!activityVerdict.isEmpty() && !activityVerdict.equals(it.verdict)) continue;
            shownItems.add(it);
        }
        if (!activityVerdict.isEmpty()) {
            int color = "HOLD".equals(activityVerdict) ? RED : "CHECK".equals(activityVerdict) ? AMBER : GREEN;
            int bg = "HOLD".equals(activityVerdict) ? RED_BG : "CHECK".equals(activityVerdict) ? AMBER_BG : GREEN_BG;
            LinearLayout bar = card(bg, color, 14, 12);
            bar.setOrientation(LinearLayout.HORIZONTAL);
            bar.setGravity(Gravity.CENTER_VERTICAL);
            String name = "HOLD".equals(activityVerdict) ? "High Risk" : "CHECK".equals(activityVerdict) ? "Needs Review" : "Clear";
            TextView lbl = bold(name + "  \u00b7  " + shownItems.size(), 13.5f, color);
            bar.addView(lbl, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            TextView all = bold("Show all", 12.5f, CYAN);
            all.setPadding(dp(8), dp(6), dp(4), dp(6));
            all.setOnClickListener(v -> { activityVerdict = ""; activityPage = 0; renderActivity(); });
            bar.addView(all);
            activityList.addView(bar, match(0));
            LinearLayout.LayoutParams gap = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1);
            gap.topMargin = dp(10);
            activityList.addView(new View(this), gap);
        }
        if (shownItems.isEmpty()) {
            LinearLayout c = card(PANEL, LINE, 16, 16);
            String msg;
            if (activityFilter == 3) msg = "No flagged email yet. Tap Email Guard to connect your mailbox.";
            else if (activityFilter == 2) msg = "No call alerts yet. Turn on Call Guard, then tap Start listening when a call is on speaker.";
            else if ("OK".equals(activityVerdict)) msg = "No clear messages in the list yet. Run a new scan to load them.";
            else if ("CHECK".equals(activityVerdict) || "HOLD".equals(activityVerdict)) msg = "No message in this group. Run a new scan to refresh the list.";
            else msg = "No flagged SMS yet. Tap the blue shield below to scan your inbox.";
            TextView t = label(msg, 13, MUTED);
            t.setLineSpacing(dp(3), 1f);
            c.addView(t);
            activityList.addView(c);
            return;
        }
        int pages = (shownItems.size() + PAGE_SIZE - 1) / PAGE_SIZE;
        if (activityPage >= pages) activityPage = pages - 1;
        if (activityPage < 0) activityPage = 0;
        int start = activityPage * PAGE_SIZE;
        int end = Math.min(start + PAGE_SIZE, shownItems.size());
        for (int i = start; i < end; i++) activityList.addView(activityRow(shownItems.get(i), true), match(8));
        activityList.addView(pagerRow(activityPage, pages, p -> { activityPage = p; renderActivity(); }), match(14));
    }

    private LinearLayout pagerRow(int page, int pages, IntConsumer onPage) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        Button prev = ghost("Previous");
        prev.setTextSize(13);
        prev.setPadding(dp(12), dp(8), dp(12), dp(8));
        prev.setMinHeight(dp(44));
        prev.setEnabled(page > 0);
        prev.setAlpha(page > 0 ? 1f : 0.4f);
        prev.setOnClickListener(v -> onPage.accept(page - 1));
        Button next = ghost("Next");
        next.setTextSize(13);
        next.setPadding(dp(12), dp(8), dp(12), dp(8));
        next.setMinHeight(dp(44));
        next.setEnabled(page < pages - 1);
        next.setAlpha(page < pages - 1 ? 1f : 0.4f);
        next.setOnClickListener(v -> onPage.accept(page + 1));
        TextView mid = label("Page " + (page + 1) + " of " + pages, 12.5f, MUTED);
        mid.setGravity(Gravity.CENTER);
        row.addView(prev);
        row.addView(mid, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(next);
        return row;
    }

    // ---------- PROTECTION ----------
    private void buildProtection() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(headerRow("Protection", "home"));

        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setGravity(Gravity.CENTER_HORIZONTAL);
        hero.setPadding(dp(16), dp(22), dp(16), dp(22));
        hero.setBackground(grad(Color.parseColor("#1F3E9E"), Color.parseColor("#0B1B4A"), Color.parseColor("#3E6BFF"), 20));
        FrameLayout hIcon = new FrameLayout(this);
        hIcon.setBackground(box(Color.parseColor("#12306E"), Color.parseColor("#5C86FF"), 18));
        hIcon.addView(icon(R.drawable.ic_shield_check, 34, GREEN));
        hero.addView(hIcon, lp(dp(64), dp(64)));
        hero.addView(bold("Advanced Protection", 19, TEXT), match(12));
        TextView hs = label("Hold checks your SMS and call words for scams on this phone in real time.", 12.5f, Color.parseColor("#C6D6FF"));
        hs.setGravity(Gravity.CENTER);
        hs.setLineSpacing(dp(2), 1f);
        hero.addView(hs, match(6));
        root.addView(hero, match(16));

        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(chips, match(16));
        String[] names = {"All", "Active", "Setup"};
        for (int i = 0; i < 3; i++) {
            final int idx = i;
            TextView c = bold(names[i], 12.5f, MUTED);
            c.setGravity(Gravity.CENTER);
            c.setPadding(dp(10), dp(9), dp(10), dp(9));
            c.setBackground(box(PANEL, LINE, 18));
            c.setOnClickListener(v -> { protFilter = idx; renderProtection(); });
            protChips[i] = c;
            LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) cp.leftMargin = dp(8);
            chips.addView(c, cp);
        }

        protList = new LinearLayout(this);
        protList.setOrientation(LinearLayout.VERTICAL);
        root.addView(protList, match(16));

        root.addView(caps("TOOLS", MUTED), match(22));
        LinearLayout tools = card(PANEL, LINE, 18, 6);
        root.addView(tools, match(10));
        tools.addView(menuRow(R.drawable.ic_chat, "Check a message or call words", "Paste, speak or upload a transcript", "check"));
        tools.addView(menuRow(R.drawable.ic_phone, "Call Guard and live call check", "Listen on speaker or upload a recording", "calls"));
        addPage("protection", s);
    }

    private LinearLayout menuRow(int ic, String title, String sub, String page) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(8), dp(12), dp(8), dp(12));
        row.setClickable(true);
        row.setMinimumHeight(dp(60));
        row.setOnClickListener(v -> {
            if (page.startsWith("info:")) openInfo(page.substring(5));
            else switchPage(page);
        });
        row.addView(badge(ic, 38, BLUE_SOFT, CYAN));
        LinearLayout txt = new LinearLayout(this);
        txt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tlp.leftMargin = dp(12);
        txt.addView(bold(title, 14, TEXT));
        txt.addView(label(sub, 11.5f, MUTED), match(2));
        row.addView(txt, tlp);
        row.addView(icon(R.drawable.ic_chevron, 20, FAINT));
        return row;
    }

    private void renderProtection() {
        if (protList == null) return;
        for (int i = 0; i < 3; i++) {
            boolean on = i == protFilter;
            protChips[i].setTextColor(on ? Color.WHITE : MUTED);
            protChips[i].setBackground(grad(on ? BLUE : PANEL, on ? BLUE_D : PANEL, on ? 0 : LINE, 18));
        }
        protList.removeAllViews();
        boolean sms = smsOn(), watch = watchPref();
        if (protFilter == 0 || (protFilter == 1 && sms)) {
            protList.addView(guardRow(R.drawable.ic_chat, "SMS Guard", "Detect and flag scam SMS. Old inbox scans are free.", sms, true, true), match(8));
        }
        if (protFilter == 0 || (protFilter == 1 && watch)) {
            protList.addView(guardRow(R.drawable.ic_phone, "Call Guard", "Watch for calls and flag scam words on speaker.", watch, true, false), match(8));
        }
        if (protFilter == 0 || protFilter == 2) {
            protList.addView(guardRow(R.drawable.ic_mail, "Email Guard", emailConnected() ? "Connected. Tap to check your inbox." : "Connect your mailbox on this phone.", emailConnected(), false, false), match(8));
            boolean webOn = WebGuardService.isEnabled(this);
            protList.addView(guardRow(R.drawable.ic_globe, "Web Guard", webOn ? "Connected. Browser warnings are on." : "Check links and get browser warnings.", webOn, false, false), match(8));
        }
        if (protList.getChildCount() == 0) {
            LinearLayout c = card(PANEL, LINE, 16, 16);
            c.addView(label("Nothing here yet. Open the Setup tab to turn on a guard.", 13, MUTED));
            protList.addView(c);
        }
    }

    private LinearLayout guardRow(int ic, String title, String sub, boolean on, boolean hasSwitch, boolean smsRow) {
        LinearLayout row = card(PANEL, LINE, 18, 14);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(72));
        row.addView(badge(ic, 44, on ? GREEN_BG : BLUE_SOFT, on ? GREEN : CYAN));
        LinearLayout txt = new LinearLayout(this);
        txt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tlp.leftMargin = dp(12);
        txt.addView(bold(title, 14.5f, TEXT));
        txt.addView(label(sub, 11.5f, MUTED), match(2));
        row.addView(txt, tlp);
        if (hasSwitch) {
            Switch sw = new Switch(this);
            sw.setShowText(false);
            sw.setChecked(on);
            sw.setOnCheckedChangeListener((cb, checked) -> {
                if (updatingUi) return;
                if (smsRow) {
                    if (checked) { cb.setChecked(false); requestSms(); }
                    else {
                        cb.setChecked(true);
                        Toast.makeText(getApplicationContext(), "To turn off SMS Guard, remove SMS permission in Android Settings.", Toast.LENGTH_LONG).show();
                        try { startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName()))); } catch (Exception ignored) {}
                    }
                } else {
                    if (checked) {
                        if (!phoneStateOn()) {
                            pendingCallWatch = true;
                            cb.setChecked(false);
                            requestPermissions(new String[]{Manifest.permission.READ_PHONE_STATE}, REQ_PHONE);
                        } else startCallWatch();
                    } else stopCallWatch();
                }
            });
            row.addView(sw);
        } else {
            boolean web = title.startsWith("Web");
            boolean email = title.startsWith("Email");
            if (email) {
                row.setClickable(true);
                row.setOnClickListener(v -> switchPage("email"));
            } else if (web) {
                row.setClickable(true);
                row.setOnClickListener(v -> switchPage("web"));
            }
            String pillText = web ? (on ? "Connected" : "Set Up") : email ? (on ? "Connected" : "Not Connected") : "Not Connected";
            int pillColor = (email || web) && on ? GREEN : AMBER;
            int pillBg = (email || web) && on ? GREEN_BG : AMBER_BG;
            TextView pill = bold(pillText, 10.5f, pillColor);
            pill.setPadding(dp(9), dp(5), dp(9), dp(5));
            pill.setBackground(box(pillBg, 0, 14));
            row.addView(pill);
        }
        return row;
    }

    // ---------- ALERT DETAIL ----------
    private void buildAlertPage() {
        ScrollView s = pageScroll();
        alertRoot = pageRoot(s);
        addPage("alert", s);
    }

    private void showAlert(Item it) {
        alertRoot.removeAllViews();
        final boolean hold = "HOLD".equals(it.verdict);
        final boolean check = "CHECK".equals(it.verdict);
        int color = hold ? RED : check ? AMBER : GREEN;
        int bg = hold ? RED_BG : check ? AMBER_BG : GREEN_BG;

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout back = new FrameLayout(this);
        back.setBackground(box(PANEL, LINE, 14));
        back.addView(icon(R.drawable.ic_chevron, 22, TEXT));
        back.getChildAt(0).setRotation(180);
        back.setLayoutParams(lp(dp(42), dp(42)));
        back.setOnClickListener(v -> switchPage("activity"));
        head.addView(back);
        TextView title = bold("Security Alert", 18, TEXT);
        title.setGravity(Gravity.CENTER);
        head.addView(title, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView pill = bold(hold ? "High Risk" : check ? "Check" : "Clear", 11, color);
        pill.setPadding(dp(10), dp(6), dp(10), dp(6));
        pill.setBackground(box(bg, color, 14));
        head.addView(pill);
        alertRoot.addView(head);

        FrameLayout big = new FrameLayout(this);
        big.setBackground(box(bg, color, 32));
        big.addView(icon(R.drawable.ic_warning, 54, color));
        alertRoot.addView(big, centered(dp(96), dp(96), 26));

        boolean isEmail = "email".equals(it.kind);
        TextView h = bold(hold ? (isEmail ? "Suspicious Email Detected" : "Suspicious Message Detected") : check ? (isEmail ? "Check This Email" : "Check This Message") : (isEmail ? "Email Looks Clear" : "Message Looks Clear"), 20, TEXT);
        h.setGravity(Gravity.CENTER);
        alertRoot.addView(h, match(14));
        TextView when = label((it.sender.isEmpty() ? "Unknown sender" : it.sender) + "  \u00b7  " + shortTime(it.time), 12, MUTED);
        when.setGravity(Gravity.CENTER);
        alertRoot.addView(when, match(6));

        LinearLayout msgBox = card(PANEL2, LINE2, 16, 14);
        msgBox.addView(label(it.body, 14.5f, TEXT));
        alertRoot.addView(msgBox, match(18));

        ScamText.Result r = ScamText.analyze(it.body, it.kind, it.sender);
        alertRoot.addView(bold("Why HOLD flagged it?", 15.5f, TEXT), match(22));
        if (r.findings.isEmpty()) {
            TextView none = label("No strong clue found. Treat this message with care.", 13.5f, MUTED);
            alertRoot.addView(none, match(8));
        }
        String advice = "";
        for (ScamText.Finding f : r.findings) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.TOP);
            FrameLayout ck = new FrameLayout(this);
            ck.setBackground(box(Color.parseColor("#12352E"), 0, 10));
            ck.addView(icon(R.drawable.ic_shield_check, 16, GREEN));
            row.addView(ck, lp(dp(24), dp(24)));
            TextView ft = label(f.title, 13.5f, TEXT);
            ft.setLineSpacing(dp(2), 1f);
            LinearLayout.LayoutParams flp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            flp.leftMargin = dp(10);
            row.addView(ft, flp);
            alertRoot.addView(row, match(12));
            if (advice.isEmpty() && "high".equals(f.severity)) advice = f.advice;
        }
        if (advice.isEmpty()) advice = "Do not share a code, PIN or password. Open the company app yourself. Call the number on your bank card.";
        alertRoot.addView(adviceCard(advice), match(18));

        Button safe = primary("Mark as safe");
        safe.setOnClickListener(v -> {
            markSafe(it);
            switchPage("activity");
        });
        alertRoot.addView(safe, match(22));
        LinearLayout secondary = new LinearLayout(this);
        secondary.setOrientation(LinearLayout.HORIZONTAL);
        Button close = ghost("Close");
        close.setOnClickListener(v -> switchPage("activity"));
        Button del = ghost("Delete alert");
        del.setTextColor(RED);
        del.setOnClickListener(v -> {
            removeItem(it);
            Toast.makeText(getApplicationContext(), "Alert deleted.", Toast.LENGTH_SHORT).show();
            switchPage("activity");
        });
        LinearLayout.LayoutParams c1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        c1.topMargin = dp(10);
        secondary.addView(close, c1);
        LinearLayout.LayoutParams c2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        c2.topMargin = dp(10); c2.leftMargin = dp(10);
        secondary.addView(del, c2);
        alertRoot.addView(secondary);
        TextView foot = label("Hold checks the words only. A phone number can be faked.", 11.5f, FAINT);
        foot.setGravity(Gravity.CENTER);
        alertRoot.addView(foot, match(16));
        switchPage("alert");
    }

    private LinearLayout adviceCard(String advice) {
        LinearLayout c = card(Color.parseColor("#10265C"), BLUE, 16, 14);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.addView(badge(R.drawable.ic_shield_check, 34, Color.parseColor("#17337A"), CYAN));
        TextView t = bold("Recommended Action", 14.5f, TEXT);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        tlp.leftMargin = dp(10);
        top.addView(t, tlp);
        c.addView(top);
        TextView a = label(advice, 13.5f, Color.parseColor("#D3E0FF"));
        a.setLineSpacing(dp(3), 1f);
        c.addView(a, match(10));
        return c;
    }

    private LinearLayout.LayoutParams centered(int w, int h, int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(w, h);
        p.topMargin = dp(top);
        p.gravity = Gravity.CENTER_HORIZONTAL;
        return p;
    }

    // ---------- EMAIL GUARD ----------
    private boolean emailConnected() {
        android.content.SharedPreferences sp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        return !sp.getString("email_user", "").isEmpty() && !sp.getString("email_pass", "").isEmpty();
    }

    private static String defaultImapHost(String email) {
        String d = email == null ? "" : email.toLowerCase(Locale.ROOT);
        int at = d.lastIndexOf('@');
        d = at >= 0 ? d.substring(at + 1).trim() : "";
        if (d.equals("gmail.com") || d.equals("googlemail.com")) return "imap.gmail.com";
        if (d.equals("outlook.com") || d.equals("hotmail.com") || d.equals("live.com") || d.equals("office365.com") || d.equals("outlook.ng")) return "outlook.office365.com";
        if (d.equals("yahoo.com") || d.equals("yahoo.co.uk")) return "imap.mail.yahoo.com";
        if (d.equals("icloud.com") || d.equals("me.com")) return "imap.mail.me.com";
        if (d.equals("proton.me") || d.equals("protonmail.com")) return "127.0.0.1";
        return d.isEmpty() ? "" : "imap." + d;
    }

    private void buildEmail() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(headerRow("Email Guard", "home"));
        emailRoot = new LinearLayout(this);
        emailRoot.setOrientation(LinearLayout.VERTICAL);
        root.addView(emailRoot, match(16));
        addPage("email", s);
    }

    private void renderEmail() {
        if (emailRoot == null) return;
        emailRoot.removeAllViews();
        android.content.SharedPreferences sp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        String user = sp.getString("email_user", "");
        String host = sp.getString("email_host", "");
        boolean conn = emailConnected();
        LinearLayout hero = card(Color.parseColor("#10265C"), BLUE, 18, 16);
        hero.setOrientation(LinearLayout.HORIZONTAL);
        hero.setGravity(Gravity.CENTER_VERTICAL);
        hero.addView(badge(R.drawable.ic_mail, 44, Color.parseColor("#17337A"), CYAN));
        LinearLayout htxt = new LinearLayout(this);
        htxt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        hlp.leftMargin = dp(12);
        htxt.addView(bold(conn ? "Mailbox connected" : "Connect your mailbox", 16, TEXT));
        htxt.addView(label(conn ? user + "  \u00b7  " + host : "Hold checks recent emails on this phone for scam signs.", 11.5f, Color.parseColor("#C6D6FF")), match(3));
        hero.addView(htxt, hlp);
        emailRoot.addView(hero, match(0));

        if (!conn) {
            LinearLayout form = card(PANEL, LINE, 18, 16);
            form.addView(bold("Email address", 13, MUTED));
            emailAddr = input("you@gmail.com", false);
            emailAddr.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
            form.addView(emailAddr, match(6));
            form.addView(bold("App password", 13, MUTED), match(14));
            emailPass = input("App password from your mail provider", false);
            emailPass.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
            form.addView(emailPass, match(6));
            form.addView(bold("IMAP server", 13, MUTED), match(14));
            emailServer = input("imap.gmail.com", false);
            emailServer.setText("imap.gmail.com");
            form.addView(emailServer, match(6));
            TextView hint = label("Gmail: turn on 2-Step Verification, then create an App Password at myaccount.google.com/apppasswords. Use that 16-letter password here. Hold reads only the last 15 emails over TLS and checks them on this phone.", 11.5f, MUTED);
            hint.setLineSpacing(dp(2), 1f);
            form.addView(hint, match(12));
            emailRoot.addView(form, match(12));

            emailStatus = label(emailBusy ? "Connecting and checking your inbox..." : "", 12.5f, CYAN);
            emailRoot.addView(emailStatus, match(10));
            Button go = primary(emailBusy ? "Checking..." : "Connect and check");
            go.setEnabled(!emailBusy);
            go.setAlpha(emailBusy ? 0.5f : 1f);
            go.setOnClickListener(v -> {
                String u = emailAddr.getText().toString().trim();
                String p = emailPass.getText().toString().trim();
                String h = emailServer.getText().toString().trim();
                if (!u.contains("@") || p.isEmpty()) {
                    Toast.makeText(getApplicationContext(), "Enter your email address and app password.", Toast.LENGTH_LONG).show();
                    return;
                }
                if (h.isEmpty()) h = defaultImapHost(u);
                if (h.isEmpty()) { Toast.makeText(getApplicationContext(), "Enter the IMAP server for your mail.", Toast.LENGTH_LONG).show(); return; }
                runEmailCheck(u, p, h, false);
            });
            emailRoot.addView(go, match(16));
            TextView note = label("Your app password stays in this app's private data on this phone. Hold sends it only to your mail server. Use Disconnect to remove it.", 11.5f, FAINT);
            note.setLineSpacing(dp(2), 1f);
            emailRoot.addView(note, match(12));
            return;
        }

        long checked = sp.getLong("email_checked_at", 0);
        int total = sp.getInt("email_total", 0), flagged = sp.getInt("email_flagged", 0);
        LinearLayout sum = card(PANEL, LINE, 18, 16);
        sum.addView(caps("LAST CHECK", FAINT));
        sum.addView(bold(checked == 0 ? "Not checked yet" : fullDate(checked), 14, TEXT), match(6));
        if (checked > 0) {
            sum.addView(label(total + " emails checked  \u00b7  " + flagged + " flagged  \u00b7  " + (total - flagged) + " clear", 12.5f, MUTED), match(6));
        }
        emailRoot.addView(sum, match(12));

        emailStatus = label(emailBusy ? "Checking your inbox..." : "", 12.5f, CYAN);
        emailRoot.addView(emailStatus, match(10));
        Button now = primary(emailBusy ? "Checking..." : "Check inbox now");
        now.setEnabled(!emailBusy);
        now.setAlpha(emailBusy ? 0.5f : 1f);
        now.setOnClickListener(v -> runEmailCheck(user, sp.getString("email_pass", ""), host, true));
        emailRoot.addView(now, match(12));

        List<Item> mailAlerts = new ArrayList<>();
        for (Item it : items) if ("email".equals(it.kind)) mailAlerts.add(it);
        emailRoot.addView(bold("Flagged emails", 16.5f, TEXT), match(22));
        if (mailAlerts.isEmpty()) {
            TextView none = label("No flagged email in the last check.", 13, MUTED);
            emailRoot.addView(none, match(6));
        } else {
            int max = Math.min(10, mailAlerts.size());
            for (int i = 0; i < max; i++) {
                Item it = mailAlerts.get(i);
                LinearLayout c = card(PANEL, "HOLD".equals(it.verdict) ? RED : AMBER, 16, 13);
                c.setClickable(true);
                c.setOnClickListener(v -> showAlert(it));
                c.addView(bold(it.verdict, 11.5f, "HOLD".equals(it.verdict) ? RED : AMBER));
                c.addView(bold(it.sender, 12.5f, MUTED), match(4));
                TextView b = label(it.body.length() > 140 ? it.body.substring(0, 140) + "..." : it.body, 13, TEXT);
                b.setLineSpacing(dp(2), 1f);
                c.addView(b, match(4));
                emailRoot.addView(c, match(8));
            }
            if (mailAlerts.size() > max) emailRoot.addView(label("Showing " + max + " of " + mailAlerts.size() + ". Open Activity to see all.", 11.5f, MUTED), match(8));
        }

        LinearLayout emailActions = new LinearLayout(this);
        emailActions.setOrientation(LinearLayout.HORIZONTAL);
        Button act = ghost("View all email alerts");
        act.setOnClickListener(v -> { activityFilter = 3; activityVerdict = ""; activityPage = 0; switchPage("activity"); });
        Button off = ghost("Disconnect mailbox");
        off.setTextColor(RED);
        off.setOnClickListener(v -> {
            AlertDialog.Builder b = new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_Material_Dialog_Alert);
            b.setTitle("Disconnect mailbox?");
            b.setMessage("Hold will forget your mail login and remove the saved email alerts from this phone.");
            b.setNegativeButton("Cancel", null);
            b.setPositiveButton("Disconnect", (d, w) -> {
                sp.edit().remove("email_user").remove("email_pass").remove("email_host")
                    .remove("email_checked_at").remove("email_total").remove("email_flagged").apply();
                items.removeIf(x -> "email".equals(x.kind));
                saveData();
                renderActivity(); refreshHome(); renderReports(); renderEmail();
                Toast.makeText(getApplicationContext(), "Mailbox disconnected.", Toast.LENGTH_SHORT).show();
            });
            AlertDialog d = b.show();
            d.getWindow().setBackgroundDrawable(box(PANEL, LINE2, 18));
        });
        LinearLayout.LayoutParams e1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        e1.topMargin = dp(16);
        emailActions.addView(act, e1);
        LinearLayout.LayoutParams e2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        e2.topMargin = dp(16); e2.leftMargin = dp(10);
        emailActions.addView(off, e2);
        emailRoot.addView(emailActions);
    }

    private void runEmailCheck(String user, String pass, String host, boolean alreadyConnected) {
        if (emailBusy) return;
        emailBusy = true;
        if (emailStatus != null) emailStatus.setText("Connecting and checking your inbox...");
        renderEmail();
        new Thread(() -> {
            try {
                List<ImapClient.Mail> mails = ImapClient.fetchRecent(host, 993, user, pass, 15);
                List<Item> emailItems = new ArrayList<>();
                long now = System.currentTimeMillis();
                int flagged = 0;
                for (int i = 0; i < mails.size(); i++) {
                    ImapClient.Mail m = mails.get(i);
                    String full = "Subject: " + m.subject + "\n\n" + m.body;
                    ScamText.Result r = ScamText.analyze(full, "email", m.from);
                    if (!"OK".equals(r.verdict)) {
                        flagged++;
                        Item it = new Item();
                        it.verdict = r.verdict; it.kind = "email"; it.sender = m.from;
                        it.body = full.length() > 1500 ? full.substring(0, 1500) + "..." : full;
                        it.reason = ScamText.reasonLine(r); it.time = now - i;
                        emailItems.add(it);
                    }
                }
                final int total = mails.size(), fl = flagged;
                runOnUiThread(() -> {
                    emailBusy = false;
                    android.content.SharedPreferences sp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
                    sp.edit().putString("email_user", user).putString("email_pass", pass).putString("email_host", host)
                        .putLong("email_checked_at", now).putInt("email_total", total).putInt("email_flagged", fl).apply();
                    items.removeIf(x -> "email".equals(x.kind));
                    items.addAll(0, emailItems);
                    saveData();
                    renderActivity(); refreshHome(); renderReports(); renderEmail();
                    Toast.makeText(getApplicationContext(), "Checked " + total + " emails. " + fl + " flagged.", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                final String raw = e.getMessage() == null ? "" : e.getMessage();
                final String msg = raw.startsWith("Login failed") ? raw : "Could not connect to the mail server. Check your internet, the IMAP server name and the app password.";
                runOnUiThread(() -> {
                    emailBusy = false;
                    if (alreadyConnected) {
                        Toast.makeText(getApplicationContext(), msg, Toast.LENGTH_LONG).show();
                        renderEmail();
                    } else {
                        renderEmail();
                        if (emailStatus != null) emailStatus.setText(msg + " ");
                    }
                });
            }
        }).start();
    }

    // ---------- NOTIFICATIONS ----------
    private void buildNotifications() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(headerRow("Notifications", "home"));
        notifRoot = new LinearLayout(this);
        notifRoot.setOrientation(LinearLayout.VERTICAL);
        root.addView(notifRoot, match(16));
        addPage("notifs", s);
    }

    private void renderNotifications() {
        if (notifRoot == null) return;
        notifRoot.removeAllViews();
        LinearLayout status = card(PANEL, LINE, 18, 14);
        status.setOrientation(LinearLayout.HORIZONTAL);
        status.setGravity(Gravity.CENTER_VERTICAL);
        status.addView(badge(R.drawable.ic_bell, 42, notifOn() ? GREEN_BG : AMBER_BG, notifOn() ? GREEN : AMBER));
        LinearLayout st = new LinearLayout(this);
        st.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams stlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        stlp.leftMargin = dp(12);
        st.addView(bold("Alerts on this phone", 14.5f, TEXT));
        st.addView(label(notifOn() ? "On. Hold shows a banner, sound and vibration for HOLD and CHECK alerts." : "Off. Android is blocking Hold alerts.", 11.5f, notifOn() ? GREEN : AMBER), match(2));
        status.addView(st, stlp);
        if (!notifOn()) {
            TextView on = bold("Turn on", 12.5f, CYAN);
            on.setPadding(dp(8), dp(8), dp(4), dp(8));
            on.setOnClickListener(v -> requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF));
            status.addView(on);
        }
        notifRoot.addView(status, match(0));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button test = ghost("Send test alert");
        test.setTextSize(13.5f);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        test.setLayoutParams(tlp);
        test.setOnClickListener(v -> sendTestNotification());
        Button settingsBtn = ghost("Android settings");
        settingsBtn.setTextSize(13.5f);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        slp.leftMargin = dp(8);
        settingsBtn.setLayoutParams(slp);
        settingsBtn.setOnClickListener(v -> {
            try { startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName())); }
            catch (Exception e) { Toast.makeText(getApplicationContext(), "Open Android Settings to change notifications.", Toast.LENGTH_LONG).show(); }
        });
        actions.addView(test);
        actions.addView(settingsBtn);
        notifRoot.addView(actions, match(12));

        JSONArray log = loadNotifLog();
        notifRoot.addView(bold("Alert history", 16.5f, TEXT), match(22));
        notifRoot.addView(label(log.length() == 0 ? "No alerts yet." : log.length() + " alert" + (log.length() == 1 ? "" : "s") + " on this phone.", 12, MUTED), match(4));
        if (log.length() == 0) {
            LinearLayout c = card(PANEL, LINE, 16, 16);
            TextView t = label("When a new SMS shows a scam sign, Hold adds an alert here. You can delete alerts one by one or clear all.", 13, MUTED);
            t.setLineSpacing(dp(2), 1f);
            c.addView(t);
            notifRoot.addView(c, match(10));
            return;
        }
        int per = 10;
        int pages = (log.length() + per - 1) / per;
        if (notifPage >= pages) notifPage = pages - 1;
        if (notifPage < 0) notifPage = 0;
        final JSONArray flog = log;
        int newest = log.length() - 1 - notifPage * per;
        int oldest = Math.max(0, newest - per + 1);
        for (int i = newest; i >= oldest; i--) {
            try {
                JSONObject n = flog.getJSONObject(i);
                int nid = n.optInt("id", 0);
                String verdict = n.optString("verdict", "CHECK");
                int color = "HOLD".equals(verdict) ? RED : "CHECK".equals(verdict) ? AMBER : GREEN;
                int bg = "HOLD".equals(verdict) ? RED_BG : "CHECK".equals(verdict) ? AMBER_BG : GREEN_BG;
                LinearLayout row = card(PANEL, LINE, 16, 12);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.addView(badge(R.drawable.ic_warning, 36, bg, color));
                LinearLayout txt = new LinearLayout(this);
                txt.setOrientation(LinearLayout.VERTICAL);
                LinearLayout.LayoutParams tlp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
                tlp2.leftMargin = dp(10);
                txt.addView(bold(n.optString("title", "Hold alert"), 13.5f, TEXT));
                TextView sub = label(n.optString("text", ""), 11.5f, MUTED);
                sub.setMaxLines(2);
                sub.setEllipsize(android.text.TextUtils.TruncateAt.END);
                txt.addView(sub, match(2));
                txt.addView(label(shortTime(n.optLong("time", 0)), 10.5f, FAINT), match(2));
                row.addView(txt, tlp2);
                TextView del = bold("Delete", 12, RED);
                del.setPadding(dp(8), dp(12), dp(4), dp(12));
                del.setOnClickListener(v -> {
                    SmsReceiver.cancel(this, nid);
                    deleteNotifLog(nid);
                    for (Item it : new ArrayList<>(items)) if (it.notifId == nid) it.notifId = 0;
                    saveData();
                    Toast.makeText(getApplicationContext(), "Alert deleted.", Toast.LENGTH_SHORT).show();
                    renderNotifications();
                });
                row.addView(del);
                row.setClickable(true);
                row.setOnClickListener(v -> {
                    Item it = new Item();
                    it.verdict = verdict;
                    it.sender = n.optString("sender", "");
                    it.body = n.optString("body", n.optString("text", ""));
                    it.reason = n.optString("reason", "");
                    it.kind = "sms";
                    it.time = n.optLong("time", 0);
                    it.notifId = nid;
                    showAlert(it);
                });
                notifRoot.addView(row, match(8));
            } catch (Exception ignored) {}
        }
        notifRoot.addView(pagerRow(notifPage, pages, p -> { notifPage = p; renderNotifications(); }), match(12));
        Button clear = ghost("Clear all alerts");
        clear.setTextColor(RED);
        clear.setOnClickListener(v -> {
            AlertDialog.Builder b = new AlertDialog.Builder(MainActivity.this, android.R.style.Theme_Material_Dialog_Alert);
            b.setTitle("Clear all alerts?");
            b.setMessage("This removes every alert notification from this phone.");
            b.setNegativeButton("Cancel", null);
            b.setPositiveButton("Clear all", (d, w) -> {
                JSONArray cur = loadNotifLog();
                for (int i = 0; i < cur.length(); i++) SmsReceiver.cancel(this, cur.optJSONObject(i) == null ? 0 : cur.optJSONObject(i).optInt("id", 0));
                getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putString("notif_log", "[]").apply();
                for (Item it : items) it.notifId = 0;
                saveData();
                notifPage = 0;
                renderNotifications();
                Toast.makeText(getApplicationContext(), "All alerts cleared.", Toast.LENGTH_SHORT).show();
            });
            AlertDialog d = b.show();
            d.getWindow().setBackgroundDrawable(box(PANEL, LINE2, 18));
        });
        notifRoot.addView(clear, match(10));
    }

    private JSONArray loadNotifLog() {
        try {
            return new JSONArray(getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).getString("notif_log", "[]"));
        } catch (Exception e) { return new JSONArray(); }
    }

    private void deleteNotifLog(int nid) {
        JSONArray cur = loadNotifLog();
        JSONArray out = new JSONArray();
        for (int i = 0; i < cur.length(); i++) {
            JSONObject o = cur.optJSONObject(i);
            if (o != null && o.optInt("id", 0) != nid) out.put(o);
        }
        getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putString("notif_log", out.toString()).apply();
    }

    private void removeNotifLog(int nid) { deleteNotifLog(nid); }

    private void sendTestNotification() {
        if (!notifOn()) {
            Toast.makeText(getApplicationContext(), "Allow notifications first.", Toast.LENGTH_LONG).show();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            return;
        }
        long now = System.currentTimeMillis();
        int nid = (int) (now & 0x7fffffff);
        String title = "HOLD: test alert";
        String preview = "Test alert from Hold. Alerts are working.";
        ScamText.Result r = ScamText.analyze("Hold test alert. This is not a real message.", "sms", "");
        SmsReceiver.ensureChannel(this);
        SmsReceiver.notify(this, nid, title, preview, r);
        try {
            JSONArray log = loadNotifLog();
            JSONObject n = new JSONObject();
            n.put("id", nid); n.put("title", title); n.put("text", preview);
            n.put("time", now); n.put("verdict", "CHECK"); n.put("body", preview); n.put("sender", "Hold"); n.put("reason", "Test alert");
            log.put(n);
            getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putString("notif_log", log.toString()).apply();
        } catch (Exception ignored) {}
        notifPage = 0;
        renderNotifications();
        Toast.makeText(getApplicationContext(), "Test alert sent.", Toast.LENGTH_SHORT).show();
    }

    // ---------- REPORTS ----------
    private LinearLayout reportBody;
    private byte[] pendingPdf;

    private void buildReports() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(bold("Reports", 25, TEXT));
        root.addView(label("A summary of your scans and the clues Hold found.", 13.5f, MUTED), match(4));
        reportBody = new LinearLayout(this);
        reportBody.setOrientation(LinearLayout.VERTICAL);
        root.addView(reportBody, match(16));
        Button scan = primary("Scan now");
        scan.setOnClickListener(v -> switchPage("scan"));
        root.addView(scan, match(18));
        Button pdf = ghost("Download PDF report");
        pdf.setOnClickListener(v -> exportPdfReport());
        root.addView(pdf, match(10));
        addPage("reports", s);
    }

    private void renderReports() {
        if (reportBody == null) return;
        reportBody.removeAllViews();
        if (lastScanAt == 0) {
            LinearLayout c = card(PANEL, LINE, 18, 18);
            c.addView(bold("No scan yet", 16, TEXT));
            TextView t = label("Run a scan of your messages. Hold will show what it checked and what it found.", 13, MUTED);
            t.setLineSpacing(dp(3), 1f);
            c.addView(t, match(6));
            reportBody.addView(c);
            return;
        }
        LinearLayout main = card(PANEL, LINE, 18, 16);
        main.addView(caps("LAST SCAN", FAINT));
        main.addView(bold(fullDate(lastScanAt), 14, TEXT), match(6));
        main.addView(bold(String.valueOf(lastTotal), 34, TEXT), match(14));
        main.addView(label("messages checked on this phone", 12.5f, MUTED), match(2));
        main.addView(breakRow(RED, "HOLD", "Strong scam signs. Stop and check.", lastHold), match(14));
        main.addView(breakRow(AMBER, "CHECK", "One small clue. Look before you act.", lastCheck), match(10));
        main.addView(breakRow(GREEN, "Clear", "No scam sign found.", lastClear), match(10));
        reportBody.addView(main);

        LinearLayout clues = card(PANEL, LINE, 18, 16);
        clues.addView(caps("CLUES HOLD FOUND", FAINT));
        if (lastClues.length() == 0) {
            clues.addView(label("No scam clue in the last scan.", 13.5f, MUTED), match(10));
        } else {
            for (int i = 0; i < lastClues.length(); i++) {
                try {
                    JSONObject o = lastClues.getJSONObject(i);
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.addView(label(o.getString("title"), 13.5f, TEXT), new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
                    row.addView(bold(String.valueOf(o.getInt("count")), 13, AMBER));
                    clues.addView(row, match(10));
                } catch (Exception ignored) {}
            }
        }
        reportBody.addView(clues, match(12));

        LinearLayout all = card(PANEL, LINE, 18, 16);
        all.addView(caps("ALL TIME", FAINT));
        all.addView(bold("Scans run: " + scansRun, 14, TEXT), match(8));
        android.content.SharedPreferences rsp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        if (rsp.getLong("email_checked_at", 0) > 0) {
            all.addView(bold("Emails checked: " + rsp.getInt("email_total", 0) + "  (" + rsp.getInt("email_flagged", 0) + " flagged)", 13.5f, TEXT), match(8));
            all.addView(label("Last email check: " + fullDate(rsp.getLong("email_checked_at", 0)), 11.5f, MUTED), match(4));
        }
        reportBody.addView(all, match(12));
    }


    private byte[] createPdfReport() {
        int nClues = lastClues.length();
        String[] clueTitles = new String[nClues];
        int[] clueCounts = new int[nClues];
        for (int i = 0; i < nClues; i++) {
            try {
                JSONObject o = lastClues.getJSONObject(i);
                clueTitles[i] = o.optString("title", "Clue");
                clueCounts[i] = o.optInt("count", 0);
            } catch (Exception e) {
                clueTitles[i] = "Clue";
            }
        }
        List<Item> flagged = new ArrayList<>();
        for (Item it : items) {
            if ("HOLD".equals(it.verdict) || "CHECK".equals(it.verdict)) flagged.add(it);
        }
        flagged.sort((a, b) -> Long.compare(b.time, a.time));
        int nRecent = Math.min(10, flagged.size());
        String[] verdicts = new String[nRecent];
        String[] senders = new String[nRecent];
        String[] bodies = new String[nRecent];
        for (int i = 0; i < nRecent; i++) {
            Item it = flagged.get(i);
            verdicts[i] = it.verdict;
            senders[i] = it.sender;
            bodies[i] = it.body;
        }
        android.content.SharedPreferences rsp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        return PdfReport.build(System.currentTimeMillis(), lastScanAt, lastTotal, lastHold, lastCheck, lastClear,
            scansRun, rsp.getLong("email_checked_at", 0), rsp.getInt("email_total", 0), rsp.getInt("email_flagged", 0),
            clueTitles, clueCounts, verdicts, senders, bodies);
    }

    private void exportPdfReport() {
        try {
            pendingPdf = createPdfReport();
        } catch (Exception e) {
            Toast.makeText(getApplicationContext(), "Could not build the PDF report.", Toast.LENGTH_LONG).show();
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/pdf");
        intent.putExtra(Intent.EXTRA_TITLE,
            "Hold-Phone-Guard-Report-" + new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date()) + ".pdf");
        try {
            startActivityForResult(intent, REQ_PDF);
        } catch (Exception e) {
            pendingPdf = null;
            Toast.makeText(getApplicationContext(), "No file picker found to save the PDF.", Toast.LENGTH_LONG).show();
        }
    }

    private LinearLayout breakRow(int color, String name, String note, int count) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.addView(dot(color));
        LinearLayout txt = new LinearLayout(this);
        txt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tlp.leftMargin = dp(10);
        txt.addView(bold(name, 13.5f, TEXT));
        txt.addView(label(note, 11.5f, MUTED), match(1));
        row.addView(txt, tlp);
        row.addView(bold(String.valueOf(count), 16, color));
        return row;
    }

    private String fullDate(long t) {
        Calendar c = Calendar.getInstance();
        c.setTimeInMillis(t);
        String[] months = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
        int h = c.get(Calendar.HOUR); if (h == 0) h = 12;
        String ap = c.get(Calendar.AM_PM) == Calendar.AM ? "AM" : "PM";
        int min = c.get(Calendar.MINUTE);
        return c.get(Calendar.DAY_OF_MONTH) + " " + months[c.get(Calendar.MONTH)] + " " + c.get(Calendar.YEAR) + ", " + h + ":" + (min < 10 ? "0" : "") + min + " " + ap;
    }

    // ---------- SETTINGS ----------
    private void buildSettings() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(bold("Settings", 25, TEXT));
        root.addView(label("Protection, permissions and limits of Hold Phone Guard.", 13.5f, MUTED), match(4));

        LinearLayout profile = card(PANEL, LINE, 18, 14);
        profile.setOrientation(LinearLayout.HORIZONTAL);
        profile.setGravity(Gravity.CENTER_VERTICAL);
        FrameLayout avatar = new FrameLayout(this);
        avatar.setBackground(box(BLUE, 0, 26));
        avatar.addView(icon(R.drawable.ic_person, 28, Color.WHITE));
        profile.addView(avatar, lp(dp(52), dp(52)));
        LinearLayout ptxt = new LinearLayout(this);
        ptxt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams ptlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        ptlp.leftMargin = dp(12);
        ptxt.addView(bold("This phone", 16, TEXT));
        ptxt.addView(label("Hold Phone Guard 1.2", 12, MUTED), match(2));
        profile.addView(ptxt, ptlp);
        profile.addView(icon(R.drawable.ic_chevron, 20, FAINT));
        root.addView(profile, match(16));

        LinearLayout group = card(PANEL, LINE, 18, 6);
        root.addView(group, match(14));
        group.addView(menuRow(R.drawable.ic_shield, "Protection Settings", "Turn guards on and off", "protection"));
        group.addView(menuRow(R.drawable.ic_lock, "Permissions", "Manage app permissions", "info:permissions"));
        group.addView(menuRow(R.drawable.ic_bell, "Notifications", "Alert history and settings", "notifs"));
        group.addView(menuRow(R.drawable.ic_chat, "Privacy & Data", "Your data and privacy", "info:privacy"));
        group.addView(menuRow(R.drawable.ic_report, "Subscription", "Your plan on this phone", "info:subscription"));
        group.addView(menuRow(R.drawable.ic_person, "About HOLD", "Version and limits", "info:about"));
        addPage("settings", s);
    }

    private void buildInfoPage() {
        ScrollView s = pageScroll();
        infoRoot = pageRoot(s);
        addPage("info", s);
    }

    private void openInfo(String key) {
        String body, title;
        String actionText = null; Runnable action = null;
        if (key.equals("permissions")) {
            title = "Permissions";
            body = "SMS: reads new SMS and old SMS in your inbox. Hold checks them on this phone.\n\nMicrophone: listens only while you tap Start listening or Play and listen.\n\nPhone access: sees when a call starts while Call Guard is on.\n\nNotifications: sends HOLD and CHECK alerts.\n\nHold works offline. It does not send SMS, call anyone or upload your messages.";
            actionText = smsOn() ? null : "Enable SMS protection";
            action = this::requestSms;
        } else if (key.equals("notifications")) {
            title = "Notifications";
            body = "Hold sends a notification when an SMS or call words show a scam sign.\n\nHOLD means strong scam signs. CHECK means look before you act.\n\nAndroid controls alert sounds and banners for this app.";
            actionText = "Open notification settings";
            action = () -> { try { startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName())); } catch (Exception e) { Toast.makeText(getApplicationContext(), "Open Android Settings to change notifications.", Toast.LENGTH_LONG).show(); } };
        } else if (key.equals("privacy")) {
            title = "Privacy & Data";
            body = "Hold Phone Guard checks your messages on this phone. Your messages and recordings stay on this phone and are not uploaded.\n\nEmail Guard connects to your mail server over TLS and stores your mail app password only in this app's private data on this phone. Tap Disconnect on Email Guard to remove it.\n\nHold does not send SMS, does not call anyone and does not share your data.\n\nScanned results are kept on this phone so you can see your report. You can clear them below.";
            actionText = "Clear scan history";
            action = () -> { items.clear(); lastTotal = lastHold = lastCheck = lastClear = 0; lastScanAt = 0; scansRun = 0; lastClues = new JSONArray(); saveData(); renderActivity(); renderReports(); refreshHome(); Toast.makeText(getApplicationContext(), "Scan history cleared.", Toast.LENGTH_SHORT).show(); };
        } else if (key.equals("subscription")) {
            title = "Subscription";
            body = "Hold Phone Guard is included with Hold. There is no plan to buy on this phone.\n\nFor business accounts, licences and more checks each day, use your Hold workspace.";
        } else {
            title = "About HOLD";
            body = "Hold Phone Guard 1.4\n\nHold checks the words in SMS, chat messages, emails and call transcripts for scam signs. It uses the same rules as Hold's message checker.\n\nEmail Guard connects to your mailbox by IMAP over TLS. Your email password is stored only in this app's private data on this phone and is sent only to your mail server.\n\nLimits: Hold cannot hear the call line directly and cannot check who is calling. A phone number can be faked. Hold listens through the microphone when a call is on speaker.\n\nHold is a scam-word checker. It is not an antivirus app or a live call recorder.";
        }
        infoRoot.removeAllViews();
        infoRoot.addView(headerRow(title, "settings"));
        LinearLayout c = card(PANEL, LINE, 18, 16);
        TextView t = label(body, 13.5f, TEXT);
        t.setLineSpacing(dp(4), 1f);
        c.addView(t);
        infoRoot.addView(c, match(16));
        if (actionText != null && action != null) {
            Button b = primary(actionText);
            final Runnable act = action;
            b.setOnClickListener(v -> act.run());
            infoRoot.addView(b, match(16));
        }
        switchPage("info");
    }

    // ---------- SCAN ----------
    private void buildScan() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(bold("Scan", 25, TEXT));
        root.addView(label("Check your SMS, call words and links for threats.", 13.5f, MUTED), match(4));

        FrameLayout radarBox = new FrameLayout(this);
        radar = new RadarView(this);
        radarBox.addView(radar, new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        FrameLayout core = new FrameLayout(this);
        core.setBackground(box(Color.parseColor("#0C2B28"), GREEN, 40));
        core.addView(icon(R.drawable.ic_shield_check, 42, GREEN));
        radarBox.addView(core, new FrameLayout.LayoutParams(dp(82), dp(82), Gravity.CENTER));
        root.addView(radarBox, centered(LinearLayout.LayoutParams.MATCH_PARENT, dp(226), 8));

        scanPhase = bold("Ready to scan", 19, TEXT);
        scanPhase.setGravity(Gravity.CENTER);
        root.addView(scanPhase, match(2));
        scanPhaseSub = label("Hold checks old SMS on this phone. Nothing is uploaded.", 12.5f, MUTED);
        scanPhaseSub.setGravity(Gravity.CENTER);
        root.addView(scanPhaseSub, match(4));

        LinearLayout list = card(PANEL, LINE, 18, 14);
        root.addView(list, match(16));
        String[] steps = {"Reading messages", "Checking links", "Looking for scam words", "Scoring each message"};
        for (int i = 0; i < 4; i++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            ImageView ck = icon(R.drawable.ic_shield_check, 19, FAINT);
            row.addView(ck);
            LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(dp(19), dp(19));
            ck.setLayoutParams(ip);
            TextView t = label(steps[i], 13.5f, TEXT);
            LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            tp.leftMargin = dp(10);
            row.addView(t, tp);
            checkIcons[i] = ck;
            LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            if (i > 0) rp.topMargin = dp(12);
            list.addView(row, rp);
        }

        scanField = label("", 15, TEXT);
        scanField.setBackground(box(PANEL2, LINE2, 14));
        scanField.setPadding(dp(14), dp(13), dp(14), dp(13));
        scanField.setMinHeight(dp(50));
        dropdown(scanField, SCAN_OPTIONS, 0, which -> scanScope = which);
        root.addView(scanField, match(14));

        scanBtn = primary("Start scan");
        scanBtn.setOnClickListener(v -> {
            if (scanning) stopScanUi();
            else startScan(false);
        });
        root.addView(scanBtn, match(12));

        LinearLayout tip = card(Color.parseColor("#2A1F0C"), Color.parseColor("#7A5A1C"), 18, 14);
        tip.setOrientation(LinearLayout.HORIZONTAL);
        tip.setGravity(Gravity.TOP);
        tip.addView(badge(R.drawable.ic_warning, 36, AMBER_BG, AMBER));
        LinearLayout tt = new LinearLayout(this);
        tt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams ttlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        ttlp.leftMargin = dp(12);
        tt.addView(bold("Security Tip", 14, AMBER));
        TextView tipBody = label("HOLD means strong scam signs. CHECK means one small clue, so look before you act. Clear means Hold found no scam sign.", 12.5f, Color.parseColor("#EAD9B5"));
        tipBody.setLineSpacing(dp(2), 1f);
        tt.addView(tipBody, match(4));
        tip.addView(tt, ttlp);
        root.addView(tip, match(14));

        scanSummary = label("", 14.5f, TEXT);
        scanSummary.setLineSpacing(dp(3), 1f);
        scanSummary.setVisibility(View.GONE);
        root.addView(scanSummary, match(18));
        scanSubNote = label("Tap a card to see why Hold flagged it. If it is a normal message, tap Mark as safe.", 12.5f, MUTED);
        scanSubNote.setLineSpacing(dp(2), 1f);
        scanSubNote.setVisibility(View.GONE);
        root.addView(scanSubNote, match(6));
        scanList = new LinearLayout(this);
        scanList.setOrientation(LinearLayout.VERTICAL);
        root.addView(scanList, match(8));
        addPage("scan", s);
        restoreScanUi();
    }

    private void restoreScanUi() {
        if (scanSummary == null) return;
        if (lastScanAt == 0) return;
        scanSummary.setVisibility(View.VISIBLE);
        scanSummary.setTextColor(lastHold > 0 ? RED : (lastCheck > 0 ? AMBER : GREEN));
        scanSummary.setText("Checked " + lastTotal + " messages.\n" + lastHold + " HOLD, " + lastCheck + " CHECK, " + lastClear + " clear.");
        scanSubNote.setVisibility(View.VISIBLE);
        scanPhase.setText("Last scan");
        scanPhaseSub.setText(fullDate(lastScanAt));
        for (int i = 0; i < 4; i++) ((ImageView) checkIcons[i]).setColorFilter(GREEN);
        renderScanList();
    }

    private void renderScanList() {
        scanList.removeAllViews();
        List<Item> flagged = new ArrayList<>();
        for (Item it : items) {
            if (!"sms".equals(it.kind)) continue;
            if ("HOLD".equals(it.verdict) || "CHECK".equals(it.verdict)) flagged.add(it);
        }
        if (flagged.isEmpty()) {
            LinearLayout c = card(PANEL, LINE, 16, 14);
            c.addView(label("No HOLD or CHECK message found in this scan.", 13.5f, MUTED));
            scanList.addView(c);
            return;
        }
        int pages = (flagged.size() + PAGE_SIZE - 1) / PAGE_SIZE;
        if (scanPage >= pages) scanPage = pages - 1;
        if (scanPage < 0) scanPage = 0;
        int start = scanPage * PAGE_SIZE;
        int end = Math.min(start + PAGE_SIZE, flagged.size());
        for (int i = start; i < end; i++) {
            Item it = flagged.get(i);
            LinearLayout c = card(PANEL, "HOLD".equals(it.verdict) ? RED : AMBER, 16, 13);
            c.setClickable(true);
            c.setOnClickListener(v -> showAlert(it));
            int color = "HOLD".equals(it.verdict) ? RED : AMBER;
            c.addView(bold(it.verdict, 11.5f, color));
            c.addView(bold(it.sender.isEmpty() ? "Unknown sender" : it.sender, 13, MUTED), match(5));
            TextView body = label(it.body.length() > 140 ? it.body.substring(0, 140) + "..." : it.body, 13.5f, TEXT);
            body.setLineSpacing(dp(2), 1f);
            c.addView(body, match(4));
            TextView why = label("Why: " + (it.reason.isEmpty() ? "needs a look" : it.reason), 12, color);
            why.setLineSpacing(dp(2), 1f);
            c.addView(why, match(8));
            scanList.addView(c, match(10));
        }
        scanList.addView(pagerRow(scanPage, pages, p -> { scanPage = p; renderScanList(); }), match(14));
    }

    private void stopScanUi() {
        scanning = false;
        scanGen++;
        scanBtn.setText("Start scan");
        scanBtn.setEnabled(true);
        scanPhase.setText("Scan stopped");
        scanPhaseSub.setText("Tap Start scan to check your messages again.");
        radar.setActive(false);
    }

    private void tickCheck(int step, int color) {
        if (step < 0 || step >= 4) return;
        ((ImageView) checkIcons[step]).setColorFilter(color);
    }

    // ---------- CHECK FORM ----------
    private void buildCheck() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(headerRow("Check a message", "protection"));
        root.addView(label("Hold checks the words for scam signs. It runs on this phone and does not upload your text.", 13, MUTED), match(12));

        LinearLayout c = card(PANEL, LINE, 18, 16);
        root.addView(c, match(16));
        c.addView(caps("WHAT DO YOU WANT TO CHECK", MUTED));
        kindField = label("", 15, TEXT);
        kindField.setBackground(box(PANEL2, LINE2, 14));
        kindField.setPadding(dp(14), dp(13), dp(14), dp(13));
        kindField.setMinHeight(dp(50));
        dropdown(kindField, KIND_OPTIONS, 0, which -> {
            checkKind = which;
            messageInput.setHint(which == 2 ? "Paste the link here, for example https://example.com" : "Paste the SMS, chat or the words from the call here.");
        });
        c.addView(kindField, match(8));

        c.addView(caps("SENDER OR CALLER NUMBER (OPTIONAL)", MUTED), match(14));
        phoneInput = input("For example 0803 000 0000", false);
        c.addView(phoneInput, match(8));

        c.addView(caps("MESSAGE OR CALL WORDS", MUTED), match(14));
        messageInput = input("Paste the SMS, chat or the words from the call here.", true);
        c.addView(messageInput, match(8));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button speakBtn = ghost("Speak instead");
        speakBtn.setOnClickListener(v -> speakIntoMessage());
        Button clearBtn = ghost("Clear");
        clearBtn.setOnClickListener(v -> { messageInput.setText(""); checkResult.setVisibility(View.GONE); });
        LinearLayout.LayoutParams l1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        l1.topMargin = dp(10);
        row.addView(speakBtn, l1);
        LinearLayout.LayoutParams l2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        l2.topMargin = dp(10); l2.leftMargin = dp(10);
        row.addView(clearBtn, l2);
        c.addView(row);

        Button checkBtn = primary("Check now");
        checkBtn.setOnClickListener(v -> {
            if (messageInput.getText().toString().trim().isEmpty()) {
                Toast.makeText(getApplicationContext(), "Paste the words or tap Speak instead.", Toast.LENGTH_SHORT).show();
                return;
            }
            runCheck(true);
        });
        c.addView(checkBtn, match(12));

        checkResult = new LinearLayout(this);
        checkResult.setOrientation(LinearLayout.VERTICAL);
        checkResult.setVisibility(View.GONE);
        root.addView(checkResult, match(14));
        addPage("check", s);
    }

    // ---------- CALLS ----------
    private void buildCalls() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(headerRow("Call Guard", "home"));

        LinearLayout info = card(PANEL, LINE, 18, 16);
        root.addView(info, match(14));
        LinearLayout itop = new LinearLayout(this);
        itop.setOrientation(LinearLayout.HORIZONTAL);
        itop.setGravity(Gravity.CENTER_VERTICAL);
        itop.addView(badge(R.drawable.ic_phone, 40, BLUE_SOFT, CYAN));
        TextView it = bold("Who does Hold hear?", 15.5f, TEXT);
        LinearLayout.LayoutParams itlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        itlp.leftMargin = dp(10);
        itop.addView(it, itlp);
        info.addView(itop);
        TextView note = label("Android blocks apps from hearing the call line. So Hold listens through this phone's microphone when you put the call on speaker. Hold hears both voices: the caller and you. Hold checks those words for scam signs and warns you.", 13, MUTED);
        note.setLineSpacing(dp(3), 1f);
        info.addView(note, match(10));
        TextView note2 = label("Hold does not hear the other person when the call is not on speaker.", 12.5f, AMBER);
        note2.setLineSpacing(dp(2), 1f);
        info.addView(note2, match(8));

        LinearLayout watchCard = card(PANEL, LINE, 18, 14);
        root.addView(watchCard, match(14));
        watchCard.setOrientation(LinearLayout.HORIZONTAL);
        watchCard.setGravity(Gravity.CENTER_VERTICAL);
        watchCard.addView(badge(R.drawable.ic_bell, 42, BLUE_SOFT, CYAN));
        LinearLayout wt = new LinearLayout(this);
        wt.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams wtlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        wtlp.leftMargin = dp(12);
        wt.addView(bold("Call watch", 15.5f, TEXT));
        callWatchStatus = label("Off", 12.5f, MUTED);
        wt.addView(callWatchStatus, match(2));
        watchCard.addView(wt, wtlp);
        callWatchSwitch = new Switch(this);
        callWatchSwitch.setShowText(false);
        watchCard.addView(callWatchSwitch);
        callWatchSwitch.setOnCheckedChangeListener((cb, checked) -> {
            if (updatingUi) return;
            if (checked) {
                if (!phoneStateOn()) {
                    pendingCallWatch = true;
                    updatingUi = true; cb.setChecked(false); updatingUi = false;
                    Toast.makeText(getApplicationContext(), "Allow phone access so Hold can see calls.", Toast.LENGTH_SHORT).show();
                    requestPermissions(new String[]{Manifest.permission.READ_PHONE_STATE}, REQ_PHONE);
                } else startCallWatch();
            } else stopCallWatch();
        });

        LinearLayout liveCard = card(PANEL, LINE, 18, 16);
        root.addView(liveCard, match(14));
        liveCard.addView(caps("LIVE CALL CHECK", FAINT));
        listenStatus = label("Stopped. Put the call on speaker, then tap Start listening.", 13.5f, MUTED);
        listenStatus.setLineSpacing(dp(2), 1f);
        liveCard.addView(listenStatus, match(8));
        liveTranscript = label("Words Hold hears will appear here.", 13.5f, TEXT);
        liveTranscript.setTypeface(Typeface.create("monospace", Typeface.NORMAL));
        liveTranscript.setBackground(box(Color.parseColor("#081428"), LINE, 14));
        liveTranscript.setPadding(dp(12), dp(12), dp(12), dp(12));
        liveTranscript.setMinHeight(dp(84));
        liveTranscript.setLineSpacing(dp(3), 1f);
        liveCard.addView(liveTranscript, match(10));
        listenBtn = primary("Start listening on speaker");
        listenBtn.setOnClickListener(v -> {
            if (listening) stopListening(); else startListening();
        });
        liveCard.addView(listenBtn, match(12));
        liveResult = new LinearLayout(this);
        liveResult.setOrientation(LinearLayout.VERTICAL);
        liveResult.setVisibility(View.GONE);
        liveCard.addView(liveResult, match(12));

        LinearLayout upCard = card(PANEL, LINE, 18, 16);
        root.addView(upCard, match(14));
        upCard.addView(caps("UPLOAD A TRANSCRIPT OR RECORDING", FAINT));
        TextView upNote = label("Choose a text transcript (.txt) and Hold checks it now. Choose an audio recording and Hold plays it out loud while it listens and flags scam words.", 12.5f, MUTED);
        upNote.setLineSpacing(dp(2), 1f);
        upCard.addView(upNote, match(8));
        uploadName = label("No file chosen yet.", 13, MUTED);
        upCard.addView(uploadName, match(10));
        LinearLayout upRow = new LinearLayout(this);
        upRow.setOrientation(LinearLayout.HORIZONTAL);
        Button textBtn = ghost("Text transcript");
        textBtn.setOnClickListener(v -> pickFile("text/*", REQ_FILE_TEXT));
        Button audioBtn = ghost("Audio recording");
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
        Button playBtn = primary("Play and listen");
        playBtn.setOnClickListener(v -> playAudioAndListen());
        Button stopPlayBtn = ghost("Stop");
        stopPlayBtn.setOnClickListener(v -> stopAudio());
        LinearLayout.LayoutParams a1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.2f);
        a1.topMargin = dp(10);
        audioButtons.addView(playBtn, a1);
        LinearLayout.LayoutParams a2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.8f);
        a2.topMargin = dp(10); a2.leftMargin = dp(10);
        audioButtons.addView(stopPlayBtn, a2);
        upCard.addView(audioButtons);
        addPage("calls", s);
    }

    // ---------- STATUS AND PERMISSIONS ----------
    private boolean smsOn() {
        return checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
            && checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED;
    }
    private boolean micOn() { return checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED; }
    private boolean phoneStateOn() { return checkSelfPermission(Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED; }
    private boolean notifOn() { return Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED; }
    private boolean watchPref() { return getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).getBoolean("call_watch", false); }

    private void requestSms() {
        List<String> need = new ArrayList<>();
        if (!smsOn()) { need.add(Manifest.permission.RECEIVE_SMS); need.add(Manifest.permission.READ_SMS); }
        if (!notifOn()) need.add(Manifest.permission.POST_NOTIFICATIONS);
        if (need.isEmpty()) { Toast.makeText(getApplicationContext(), "SMS Guard and notifications are already on.", Toast.LENGTH_SHORT).show(); return; }
        Toast.makeText(getApplicationContext(), need.size() == 1 && notifOn() ? "Allow SMS access." : "Allow SMS and notifications.", Toast.LENGTH_SHORT).show();
        requestPermissions(need.toArray(new String[0]), REQ_SMS);
    }

    private void refreshStatus() {
        boolean watch = watchPref();
        if (callWatchSwitch != null) {
            updatingUi = true;
            callWatchSwitch.setChecked(watch);
            updatingUi = false;
            callWatchStatus.setText(watch ? "On. Hold checks for calls on this phone." : "Off. Hold does not watch for calls.");
            callWatchStatus.setTextColor(watch ? GREEN : MUTED);
        }
        if ("protection".equals(current)) renderProtection();
        if ("home".equals(current)) refreshHome();
    }

    @Override protected void onResume() {
        super.onResume();
        refreshStatus();
        checkPendingAlert();
        if ("web".equals(current)) renderWeb();
        if (!receiverOn) {
            IntentFilter f = new IntentFilter(CallWatchService.ACTION_CALL_STARTED);
            f.addAction(SmsReceiver.ACTION_NEW_ALERT);
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(callStartedReceiver, f, Context.RECEIVER_NOT_EXPORTED);
            else registerReceiver(callStartedReceiver, f);
            receiverOn = true;
        }
        if (smsOn() && !notifOn()) {
            boolean asked = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).getBoolean("notif_prompt_done", false);
            if (!asked) {
                getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putBoolean("notif_prompt_done", true).apply();
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            }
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

    @Override public void onBackPressed() {
        if (current.equals("alert")) { switchPage("activity"); return; }
        if (current.equals("info")) { switchPage("settings"); return; }
        if (current.equals("protection") || current.equals("calls") || current.equals("check")) { switchPage("home"); return; }
        super.onBackPressed();
    }

    private void checkPendingAlert() {
        android.content.SharedPreferences sp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        String rawLive = sp.getString("live_items", "[]");
        boolean changed = false;
        try {
            JSONArray arr = new JSONArray(rawLive);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                long time = o.optLong("time", 0);
                String body = o.optString("body", "");
                boolean dup = false;
                for (Item x : items) if (x.time == time && x.body.equals(body)) { dup = true; break; }
                if (dup) continue;
                Item it = new Item();
                it.verdict = o.optString("verdict", "CHECK");
                it.sender = o.optString("sender", "");
                it.body = body;
                it.reason = o.optString("reason", "");
                it.kind = "sms";
                it.time = time;
                it.notifId = (int) (time & 0x7fffffff);
                items.add(0, it);
                changed = true;
            }
            if (arr.length() > 0) sp.edit().putString("live_items", "[]").apply();
        } catch (Exception ignored) {}
        if (changed) {
            if (items.size() > 5500) items.subList(5500, items.size()).clear();
            saveData();
            renderActivity();
            refreshHome();
            renderReports();
        }
    }

    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
        refreshStatus();
        if (requestCode == REQ_SMS) {
            String msg = !smsOn() ? "SMS permission was not allowed." : (notifOn() ? "SMS Guard and notifications are ON." : "SMS Guard is ON. Allow notifications to get alerts.");
            Toast.makeText(getApplicationContext(), msg, Toast.LENGTH_LONG).show();
            if ("info".equals(current)) openInfo("permissions");
            if ("notifs".equals(current)) renderNotifications();
            if ("email".equals(current)) renderEmail();
            renderProtection();
        } else if (requestCode == REQ_NOTIF) {
            Toast.makeText(getApplicationContext(), notifOn() ? "Notifications are ON." : "Notifications are off. Hold cannot show alerts.", Toast.LENGTH_LONG).show();
            if ("notifs".equals(current)) renderNotifications();
            refreshHome();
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
        Toast.makeText(getApplicationContext(), "Call Guard is on. Hold will alert you when a call starts.", Toast.LENGTH_SHORT).show();
    }
    private void stopCallWatch() {
        getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit().putBoolean("call_watch", false).apply();
        stopService(new Intent(this, CallWatchService.class));
        refreshStatus();
        Toast.makeText(getApplicationContext(), "Call Guard is off.", Toast.LENGTH_SHORT).show();
    }

    // ---------- CHECK RESULT ----------
    private String reasonLine(ScamText.Result r) { return ScamText.reasonLine(r); }

    private void runCheck(boolean toast) {
        String text = messageInput.getText().toString();
        if (checkKind == 2) {
            ScamText.Result lr = LinkCheck.analyze(text);
            renderResult(checkResult, lr);
            if (toast) Toast.makeText(getApplicationContext(), "Hold: " + lr.verdict, Toast.LENGTH_SHORT).show();
            return;
        }
        String kind = checkKind == 1 ? "call" : "sms";
        String phone = phoneInput.getText().toString();
        ScamText.Result r = ScamText.analyze(text, kind, phone);
        renderResult(checkResult, r);
        if (toast) Toast.makeText(getApplicationContext(), "Hold: " + r.verdict, Toast.LENGTH_SHORT).show();
    }

    private void renderResult(LinearLayout container, ScamText.Result r) {
        container.removeAllViews();
        int color = "HOLD".equals(r.verdict) ? RED : ("CHECK".equals(r.verdict) ? AMBER : GREEN);
        int bg = "HOLD".equals(r.verdict) ? RED_BG : ("CHECK".equals(r.verdict) ? AMBER_BG : GREEN_BG);
        container.setBackground(box(bg, color, 18));
        container.setPadding(dp(16), dp(16), dp(16), dp(16));
        container.setVisibility(View.VISIBLE);

        TextView verdict = bold(r.verdict, 12, color);
        verdict.setLetterSpacing(0.14f);
        container.addView(verdict);
        String head;
        if ("link".equals(r.kind)) {
            if ("HOLD".equals(r.verdict)) head = "This link has strong scam signs. Do not open it.";
            else if ("CHECK".equals(r.verdict)) head = "Check this link before you open it.";
            else head = "No known scam sign found in this link.";
        } else if ("HOLD".equals(r.verdict)) head = "Scam signs found. Stop and check.";
        else if ("CHECK".equals(r.verdict)) head = "Check this before you act.";
        else head = "No known scam sign found.";
        container.addView(bold(head, 18, TEXT), match(6));
        if (r.callerNote != null && !r.callerNote.isEmpty()) {
            TextView cn = label(r.callerNote, 13, Color.parseColor("#DCE6F5"));
            cn.setLineSpacing(dp(2), 1f);
            container.addView(cn, match(8));
        }
        if (r.findings.isEmpty()) {
            String okText = "link".equals(r.kind) ? "No known scam sign found. Still check the site name before you pay or log in." : "This does not prove the message is safe. Never share a code, PIN or password.";
            TextView ok = label(okText, 13.5f, Color.parseColor("#C9D6E8"));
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
            TextView d = label(f.detail, 13.5f, Color.parseColor("#C9D6E8"));
            d.setLineSpacing(dp(2), 1f);
            container.addView(d, match(4));
            TextView a = label("Next step: " + f.advice, 13.5f, TEXT);
            a.setLineSpacing(dp(2), 1f);
            container.addView(a, match(6));
        }
        if (!"link".equals(r.kind)) {
            TextView ai = label("AI writing style check: " + aiLabel(r.aiStyle.level) + ". " + r.aiStyle.note, 12, Color.parseColor("#B8C7DF"));
            ai.setLineSpacing(dp(2), 1f);
            container.addView(ai, match(14));
        }
    }

    private String aiLabel(String level) {
        if ("high".equals(level)) return "many style cues";
        if ("medium".equals(level)) return "some style cues";
        return "no strong style cues";
    }

    // ---------- WEB GUARD ----------
    private void buildWeb() {
        ScrollView s = pageScroll();
        LinearLayout root = pageRoot(s);
        root.addView(headerRow("Web Guard", "protection"));
        root.addView(label("Hold checks web links on this phone. Nothing is sent to a server.", 13, MUTED), match(12));

        LinearLayout status = card(PANEL, LINE, 18, 16);
        status.addView(caps("BROWSER WARNING", MUTED));
        webStatus = bold("", 16.5f, TEXT);
        status.addView(webStatus, match(8));
        TextView note = label("When browser warnings are on, Hold reads the address bar in Chrome, Firefox, Edge, Brave, Opera, Samsung Internet and other browsers. If a site looks risky, a Hold warning covers the top of the screen. Hold does not read your passwords or pages.", 13, MUTED);
        note.setLineSpacing(dp(2), 1f);
        status.addView(note, match(8));
        webToggle = primary("Turn on browser warnings");
        webToggle.setOnClickListener(v -> openAccessibility());
        status.addView(webToggle, match(14));
        root.addView(status, match(14));

        LinearLayout lc = card(PANEL, LINE, 18, 16);
        lc.addView(caps("CHECK A LINK", MUTED));
        webInput = input("Paste the link here, for example https://example.com", false);
        webInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        lc.addView(webInput, match(8));
        Button check = primary("Check link");
        check.setOnClickListener(v -> {
            if (webInput.getText().toString().trim().isEmpty()) {
                Toast.makeText(getApplicationContext(), "Paste the link first.", Toast.LENGTH_SHORT).show();
                return;
            }
            runWebCheck(true);
        });
        lc.addView(check, match(12));
        root.addView(lc, match(14));

        webResult = new LinearLayout(this);
        webResult.setOrientation(LinearLayout.VERTICAL);
        webResult.setVisibility(View.GONE);
        root.addView(webResult, match(14));

        root.addView(caps("RECENT BROWSER WARNINGS", MUTED), match(22));
        webRecent = new LinearLayout(this);
        webRecent.setOrientation(LinearLayout.VERTICAL);
        root.addView(webRecent, match(10));
        addPage("web", s);
        renderWeb();
    }

    private void runWebCheck(boolean toast) {
        ScamText.Result r = LinkCheck.analyze(webInput.getText().toString());
        renderResult(webResult, r);
        if (toast) Toast.makeText(getApplicationContext(), "Hold: " + r.verdict, Toast.LENGTH_SHORT).show();
    }

    private void openAccessibility() {
        if (WebGuardService.isEnabled(this)) {
            Toast.makeText(getApplicationContext(), "Browser warnings are already on. Open your browser and load a test site.", Toast.LENGTH_LONG).show();
            return;
        }
        try {
            Intent i = new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(i);
            Toast.makeText(getApplicationContext(), "Find Hold Web Guard in the list and turn it on.", Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(getApplicationContext(), "Open Settings, then Accessibility, then find Hold Web Guard.", Toast.LENGTH_LONG).show();
        }
    }

    private void renderWeb() {
        if (webStatus == null) return;
        boolean on = WebGuardService.isEnabled(this);
        webStatus.setText(on ? "Browser warnings are on." : "Browser warnings are off.");
        webStatus.setTextColor(on ? GREEN : AMBER);
        if (webToggle != null) webToggle.setText(on ? "Browser warnings are on" : "Turn on browser warnings");
        webRecent.removeAllViews();
        JSONArray arr = WebGuardService.recent(this);
        int shown = 0;
        for (int i = arr.length() - 1; i >= 0 && shown < 10; i--) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            shown++;
            String verdict = o.optString("verdict", "CHECK");
            String url = o.optString("url", "");
            String reason = o.optString("reason", "");
            long t = o.optLong("time", 0);
            int vc = "HOLD".equals(verdict) ? RED : AMBER;
            LinearLayout row = card(PANEL, LINE, 14, 12);
            row.addView(caps(verdict + " - " + shortTime(t), vc));
            row.addView(bold(url, 13.5f, TEXT), match(4));
            if (!reason.isEmpty()) row.addView(label(reason, 12.5f, MUTED), match(3));
            webRecent.addView(row, match(8));
        }
        if (shown == 0) {
            LinearLayout c = card(PANEL, LINE, 16, 14);
            c.addView(bold("No browser warning yet", 14, TEXT));
            c.addView(label("Warnings show here when Hold stops a risky site in your browser.", 12.5f, MUTED), match(4));
            webRecent.addView(c);
        }
    }

    // ---------- SPEECH AND FILES ----------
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
        } else if (requestCode == REQ_PDF && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri uri = data.getData();
            final byte[] bytes = pendingPdf;
            pendingPdf = null;
            if (bytes == null) return;
            new Thread(() -> {
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) throw new java.io.IOException("No output stream");
                    out.write(bytes);
                    out.flush();
                    runOnUiThread(() -> Toast.makeText(getApplicationContext(), "PDF report saved.", Toast.LENGTH_SHORT).show());
                } catch (Exception e) {
                    runOnUiThread(() -> Toast.makeText(getApplicationContext(), "Could not save the PDF report.", Toast.LENGTH_LONG).show());
                }
            }).start();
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
                switchPage("calls");
                stopListening();
                stopsAudioPlayback();
                audioButtons.setVisibility(View.GONE);
                uploadName.setText("Text file: " + displayName(uri));
                uploadName.setTextColor(TEXT);
                liveTranscript.setText(text.isEmpty() ? "(empty file)" : text);
                listenStatus.setText("Text transcript loaded. Hold checked the words.");
                ScamText.Result r = ScamText.analyze(text, "call", "");
                renderResult(liveResult, r);
                recordCallCheck(r, text);
                Toast.makeText(getApplicationContext(), "Hold: " + r.verdict, Toast.LENGTH_SHORT).show();
            });
        }).start();
    }

    private void recordCallCheck(ScamText.Result r, String text) {
        if ("OK".equals(r.verdict)) return;
        Item it = new Item();
        it.verdict = r.verdict; it.kind = "call";
        it.sender = "Call words"; it.body = text.length() > 300 ? text.substring(0, 300) : text;
        it.reason = reasonLine(r);
        items.add(0, it);
        if (items.size() > 120) items.remove(items.size() - 1);
        saveData();
        renderActivity();
        refreshHome();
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
        listenBtn.setBackground(box(PANEL2, LINE2, 14));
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
            listenBtn.setBackground(grad(BLUE, BLUE_D, 0, 16));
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
        if (!"OK".equals(r.verdict) && !r.verdict.equals(lastAlarmVerdict)) recordCallCheck(r, shown);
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

    // ---------- SCAN ----------
    private final Set<String> safeBodies = new HashSet<>();

    private String bodyKey(String body) { return String.valueOf(body == null ? "" : body.trim().hashCode()); }

    private void markSafe(Item it) {
        safeBodies.add(bodyKey(it.body));
        removeItem(it);
        Toast.makeText(getApplicationContext(), "Marked as safe. Hold will ignore it.", Toast.LENGTH_SHORT).show();
    }

    private void removeItem(Item it) {
        items.remove(it);
        if (it.notifId != 0) {
            SmsReceiver.cancel(this, it.notifId);
            removeNotifLog(it.notifId);
        }
        saveData();
        renderScanList();
        renderActivity();
        refreshHome();
        renderReports();
    }

    private void startScan(boolean permissionReady) {
        if (!permissionReady && checkSelfPermission(Manifest.permission.READ_SMS) != PackageManager.PERMISSION_GRANTED) {
            pendingScan = true;
            Toast.makeText(getApplicationContext(), "Allow SMS access to scan the inbox.", Toast.LENGTH_SHORT).show();
            requestPermissions(new String[]{Manifest.permission.READ_SMS}, REQ_INBOX);
            return;
        }
        final int scope = scanScope;
        final int gen = ++scanGen;
        scanning = true;
        scanBtn.setText("Stop scan");
        scanPhase.setText("Scanning...");
        scanPhaseSub.setText("Checking your SMS, call words and links for threats.");
        scanSummary.setVisibility(View.GONE);
        scanSubNote.setVisibility(View.GONE);
        scanList.removeAllViews();
        radar.setActive(true);
        for (int i = 0; i < 4; i++) tickCheck(i, FAINT);
        tickCheck(0, CYAN);
        handler.postDelayed(() -> { if (scanning && gen == scanGen) tickCheck(1, CYAN); }, 700);
        handler.postDelayed(() -> { if (scanning && gen == scanGen) tickCheck(2, CYAN); }, 1400);
        handler.postDelayed(() -> { if (scanning && gen == scanGen) tickCheck(3, CYAN); }, 2100);

        new Thread(() -> {
            int total = 0, hold = 0, check = 0, clear = 0;
            List<Item> scannedItems = new ArrayList<>();
            final java.util.LinkedHashMap<String, Integer> clues = new java.util.LinkedHashMap<>();
            String selection = null; String[] args = null; String sort = "date DESC"; String limit = null;
            if (scope == 0) limit = "30";
            else if (scope == 1) limit = "100";
            else if (scope == 2) {
                selection = "date>=?";
                args = new String[]{String.valueOf(System.currentTimeMillis() - 7L * 24 * 3600 * 1000)};
            }
            String fail = null;
            try (Cursor c = getContentResolver().query(Uri.parse("content://sms/inbox"), new String[]{"address", "body", "date"}, selection, args, sort)) {
                if (c != null) {
                    while (c.moveToNext() && !Thread.currentThread().isInterrupted() && gen == scanGen && (limit == null || total < Integer.parseInt(limit))) {
                        String address = c.getString(0) == null ? "Unknown sender" : c.getString(0);
                        String body = c.getString(1) == null ? "" : c.getString(1);
                        long date = c.getLong(2);
                        if (body.trim().isEmpty()) continue;
                        total++;
                        if (safeBodies.contains(bodyKey(body))) { clear++; continue; }
                        ScamText.Result r = ScamText.analyze(body, "sms", address);
                        if ("HOLD".equals(r.verdict) || "CHECK".equals(r.verdict)) {
                            if ("HOLD".equals(r.verdict)) hold++; else check++;
                            for (ScamText.Finding f : r.findings) {
                                Integer n = clues.get(f.title);
                                clues.put(f.title, n == null ? 1 : n + 1);
                            }
                        } else clear++;
                        if (scannedItems.size() < 5000) {
                            Item it = new Item();
                            it.verdict = r.verdict; it.kind = "sms"; it.sender = address;
                            it.body = body; it.reason = "OK".equals(r.verdict) ? "No scam sign found" : reasonLine(r); it.time = date;
                            scannedItems.add(it);
                        }
                    }
                }
            } catch (Exception e) {
                fail = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            }
            final int t = total, h = hold, ck = check, cl = clear;
            final String err = fail;
            runOnUiThread(() -> {
                if (gen != scanGen) return;
                scanning = false;
                radar.setActive(false);
                scanBtn.setText("Start scan");
                if (err != null) {
                    scanPhase.setText("Scan failed");
                    scanPhaseSub.setText("Hold could not read the SMS inbox. Check SMS permission.");
                    Toast.makeText(getApplicationContext(), "Could not read the SMS inbox.", Toast.LENGTH_LONG).show();
                    return;
                }
                lastTotal = t; lastHold = h; lastCheck = ck; lastClear = cl;
                lastScanAt = System.currentTimeMillis();
                scansRun++;
                JSONArray ca = new JSONArray();
                for (java.util.Map.Entry<String, Integer> e : clues.entrySet()) {
                    try { JSONObject o = new JSONObject(); o.put("title", e.getKey()); o.put("count", e.getValue()); ca.put(o); } catch (Exception ignored) {}
                }
                lastClues = ca;
                List<Item> keep = new ArrayList<>();
                for (Item x : items) if (!"sms".equals(x.kind)) keep.add(x);
                List<Item> merged = new ArrayList<>(scannedItems);
                merged.addAll(keep);
                items.clear();
                items.addAll(merged);
                scanPage = 0;
                saveData();

                for (int i = 0; i < 4; i++) tickCheck(i, GREEN);
                scanPhase.setText("Scan complete");
                scanPhaseSub.setText("Checked " + fmt(t) + " messages on this phone.");
                scanSummary.setVisibility(View.VISIBLE);
                scanSummary.setTextColor(h > 0 ? RED : (ck > 0 ? AMBER : GREEN));
                scanSummary.setText("Checked " + fmt(t) + " messages.\n" + fmt(h) + " HOLD, " + fmt(ck) + " CHECK, " + fmt(cl) + " clear.");
                scanSubNote.setVisibility(View.VISIBLE);
                renderScanList();
                refreshHome();
                renderActivity();
                renderReports();
                Toast.makeText(getApplicationContext(), "Scan done: " + h + " HOLD, " + ck + " CHECK.", Toast.LENGTH_SHORT).show();
            });
        }).start();
    }

    private String fmt(int n) { return String.format(Locale.US, "%,d", n); }

    // ---------- DATA ----------
    private void loadData() {
        android.content.SharedPreferences sp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        lastTotal = sp.getInt("last_total", 0);
        lastHold = sp.getInt("last_hold", 0);
        lastCheck = sp.getInt("last_check", 0);
        lastClear = sp.getInt("last_clear", 0);
        lastScanAt = sp.getLong("last_scan_at", 0);
        scansRun = sp.getInt("scans_run", 0);
        try { lastClues = new JSONArray(sp.getString("last_clues", "[]")); } catch (Exception e) { lastClues = new JSONArray(); }
        safeBodies.clear();
        safeBodies.addAll(sp.getStringSet("safe_bodies", new HashSet<>()));
        items.clear();
        try {
            JSONArray arr = new JSONArray(sp.getString("scan_items", "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                Item it = new Item();
                it.verdict = o.optString("verdict", "CHECK");
                it.sender = o.optString("sender", "");
                it.body = o.optString("body", "");
                it.reason = o.optString("reason", "");
                it.kind = o.optString("kind", "sms");
                it.time = o.optLong("time", 0);
                it.notifId = o.optInt("notifId", 0);
                items.add(it);
            }
        } catch (Exception ignored) {}
    }

    private void saveData() {
        android.content.SharedPreferences sp = getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE);
        JSONArray arr = new JSONArray();
        for (Item it : items) {
            try {
                JSONObject o = new JSONObject();
                o.put("verdict", it.verdict); o.put("sender", it.sender); o.put("body", it.body);
                o.put("reason", it.reason); o.put("kind", it.kind); o.put("time", it.time);
                o.put("notifId", it.notifId);
                arr.put(o);
            } catch (Exception ignored) {}
        }
        sp.edit()
            .putString("scan_items", arr.toString())
            .putInt("last_total", lastTotal).putInt("last_hold", lastHold).putInt("last_check", lastCheck).putInt("last_clear", lastClear)
            .putLong("last_scan_at", lastScanAt).putInt("scans_run", scansRun)
            .putString("last_clues", lastClues.toString())
            .putStringSet("safe_bodies", new HashSet<>(safeBodies))
            .apply();
    }

    private void handleIntent(Intent intent) {
        if (intent == null) return;
        String text = intent.getStringExtra("text");
        if (text != null && !text.trim().isEmpty()) {
            switchPage("check");
            if ("call".equalsIgnoreCase(intent.getStringExtra("kind"))) { checkKind = 1; kindField.setText(KIND_OPTIONS[1] + "   \u25BE"); kindField.setTag(1); }
            else { checkKind = 0; kindField.setText(KIND_OPTIONS[0] + "   \u25BE"); kindField.setTag(0); }
            String phone = intent.getStringExtra("phone");
            phoneInput.setText(phone == null ? "" : phone);
            messageInput.setText(text);
            runCheck(false);
            return;
        }
        if (intent.getBooleanExtra("live_call", false)) {
            switchPage("calls");
            String phone = intent.getStringExtra("phone");
            if (phone != null && !phone.isEmpty()) Toast.makeText(getApplicationContext(), "Call from " + phone + ". Put it on speaker.", Toast.LENGTH_LONG).show();
            if (!listening) startListening();
        }
    }
    @Override protected void onNewIntent(Intent intent) { super.onNewIntent(intent); setIntent(intent); handleIntent(intent); }

    // ---------- RADAR VIEW ----------
    private class RadarView extends View {
        private final Paint ring = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint ring2 = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint disc = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint arc = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint glow = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF oval = new RectF();
        private float angle = -90f;
        private boolean active = false;

        RadarView(Context c) {
            super(c);
            ring.setStyle(Paint.Style.STROKE); ring.setStrokeWidth(dp(1.2f)); ring.setColor(Color.parseColor("#2A4A8C"));
            ring2.setStyle(Paint.Style.STROKE); ring2.setStrokeWidth(dp(1f)); ring2.setColor(Color.parseColor("#1F3A70"));
            disc.setColor(Color.parseColor("#0B1E44"));
            arc.setStyle(Paint.Style.STROKE); arc.setStrokeWidth(dp(3)); arc.setStrokeCap(Paint.Cap.ROUND); arc.setColor(CYAN);
            glow.setStyle(Paint.Style.FILL); glow.setColor(Color.parseColor("#332B63FF"));
        }

        void setActive(boolean on) {
            if (active == on) return;
            active = on;
            invalidate();
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f, cy = getHeight() / 2f;
            float maxR = Math.min(cx, cy) - dp(8);
            canvas.drawCircle(cx, cy, maxR, disc);
            canvas.drawCircle(cx, cy, maxR, ring);
            canvas.drawCircle(cx, cy, maxR * 0.74f, ring2);
            canvas.drawCircle(cx, cy, maxR * 0.50f, ring2);
            canvas.drawCircle(cx, cy, maxR * 0.34f, glow);
            oval.set(cx - maxR * 0.86f, cy - maxR * 0.86f, cx + maxR * 0.86f, cy + maxR * 0.86f);
            if (active) {
                canvas.drawArc(oval, angle, 74f, false, arc);
                angle += 6f;
                if (angle > 270f) angle = -90f;
                postInvalidateOnAnimation();
            } else {
                canvas.drawArc(oval, -90f, 30f, false, arc);
            }
        }
    }
}
