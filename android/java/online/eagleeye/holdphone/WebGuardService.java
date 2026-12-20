package online.eagleeye.holdphone;

import android.accessibilityservice.AccessibilityService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Locale;

/**
 * Watches the address bar in mobile browsers and shows a Hold warning when the site looks risky.
 * Runs on the phone. Nothing is sent to a server.
 */
public class WebGuardService extends AccessibilityService {
    public static final String PREFS = "hold_phone";
    private static final String KEY_ITEMS = "web_items";
    private static final int MAX_ITEMS = 40;
    private static final long SAME_SITE_MS = 45000L;
    private static final int COL_PANEL = Color.parseColor("#0D1A33");
    private static final int COL_TEXT = Color.parseColor("#F4F8FF");
    private static final int COL_BODY = Color.parseColor("#C9D6E8");
    private static final int COL_MUTED = Color.parseColor("#93A7C9");
    private static final int COL_BLUE = Color.parseColor("#2B63FF");
    private static final int COL_BLUE_D = Color.parseColor("#1638A8");
    private static final int COL_LINE = Color.parseColor("#2C4F94");

    private WindowManager wm;
    private View overlay;
    private String lastUrl = "";
    private long lastWarnAt = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());

    public static boolean isEnabled(Context c) {
        try {
            String enabled = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (enabled == null || enabled.isEmpty()) return false;
            ComponentName cn = new ComponentName(c, WebGuardService.class);
            String full = cn.flattenToString();
            String shortName = cn.flattenToShortString();
            for (String s : TextUtils.split(enabled, ":")) {
                if (s.equalsIgnoreCase(full) || s.equalsIgnoreCase(shortName)) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    public static JSONArray recent(Context c) {
        try {
            return new JSONArray(c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_ITEMS, "[]"));
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    private static void log(Context c, String url, String verdict, String reason) {
        try {
            SharedPreferences sp = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            JSONArray arr = new JSONArray(sp.getString(KEY_ITEMS, "[]"));
            JSONObject o = new JSONObject();
            o.put("url", url); o.put("verdict", verdict); o.put("reason", reason == null ? "" : reason);
            o.put("time", System.currentTimeMillis());
            arr.put(o);
            while (arr.length() > MAX_ITEMS) arr.remove(0);
            sp.edit().putString(KEY_ITEMS, arr.toString()).apply();
        } catch (Exception ignored) {}
    }

    @Override protected void onServiceConnected() {
        super.onServiceConnected();
        wm = (WindowManager) getSystemService(WINDOW_SERVICE);
    }

    @Override public void onDestroy() {
        dismiss();
        super.onDestroy();
    }

    @Override public void onInterrupt() {
        dismiss();
    }

    @Override public void onAccessibilityEvent(AccessibilityEvent event) {
        if (event == null) return;
        String pkg = event.getPackageName() == null ? "" : event.getPackageName().toString();
        if (!isBrowser(pkg)) return;
        AccessibilityNodeInfo root;
        try {
            root = getRootInActiveWindow();
        } catch (Exception e) {
            return;
        }
        if (root == null) return;
        String url = findUrl(root, 0, new int[]{0});
        if (url == null || url.isEmpty()) return;
        String check = normalize(url);
        if (check.isEmpty()) return;
        long now = System.currentTimeMillis();
        if (check.equals(lastUrl) && now - lastWarnAt < SAME_SITE_MS) return;
        lastUrl = check;
        ScamText.Result r = LinkCheck.analyze(check);
        if ("OK".equals(r.verdict)) return;
        lastWarnAt = now;
        log(this, check, r.verdict, ScamText.reasonLine(r));
        showWarning(r, check);
    }

    private static boolean isBrowser(String pkg) {
        switch (pkg) {
            case "com.android.chrome":
            case "com.chrome.beta":
            case "com.chrome.dev":
            case "com.brave.browser":
            case "org.mozilla.firefox":
            case "org.mozilla.firefox_beta":
            case "com.microsoft.emmx":
            case "com.opera.browser":
            case "com.opera.mini.native":
            case "com.sec.android.app.sbrowser":
            case "com.android.browser":
            case "com.kiwibrowser.browser":
            case "com.ecosia.android":
            case "com.vivaldi.browser":
            case "com.duckduckgo.mobile.android":
            case "com.yandex.browser":
                return true;
            default:
                return false;
        }
    }

    /** Looks for the address bar text in the node tree. */
    private String findUrl(AccessibilityNodeInfo node, int depth, int[] seen) {
        if (node == null || depth > 24 || seen[0] > 300) return null;
        seen[0]++;
        CharSequence text = node.getText();
        CharSequence desc = node.getContentDescription();
        String id = node.getViewIdResourceName() == null ? "" : node.getViewIdResourceName().toLowerCase(Locale.ROOT);
        String cls = node.getClassName() == null ? "" : node.getClassName().toString();
        boolean looksLikeBar = id.contains("url") || id.contains("address") || id.contains("omnibox") || id.contains("location_bar") || id.contains("site_identity");
        if (text != null && (looksLikeBar || cls.endsWith("EditText"))) {
            String u = extractUrl(text.toString());
            if (u != null) return u;
        }
        if (desc != null && looksLikeBar) {
            String u = extractUrl(desc.toString());
            if (u != null) return u;
        }
        int n = node.getChildCount();
        for (int i = 0; i < n; i++) {
            AccessibilityNodeInfo child = null;
            try { child = node.getChild(i); } catch (Exception ignored) {}
            if (child == null) continue;
            String u = findUrl(child, depth + 1, seen);
            if (u != null) return u;
        }
        return null;
    }

    private static String extractUrl(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty()) return null;
        String low = s.toLowerCase(Locale.ROOT);
        boolean insecure = false;
        if (low.startsWith("not secure")) {
            insecure = true;
            s = s.substring("not secure".length()).trim();
            if (s.startsWith("|") || s.startsWith(":")) s = s.substring(1).trim();
            low = s.toLowerCase(Locale.ROOT);
        }
        if (low.startsWith("search or type") || low.startsWith("search or enter") || low.startsWith("enter a web address")) return null;
        if (low.startsWith("about:") || low.startsWith("chrome:") || low.startsWith("file:") || low.startsWith("javascript:") || low.startsWith("data:")) return null;
        if (low.startsWith("http://") || low.startsWith("https://")) return s;
        if (s.contains(" ")) return null;
        int slash = s.indexOf('/');
        String hostOnly = slash >= 0 ? s.substring(0, slash) : s;
        String hostLow = hostOnly.toLowerCase(Locale.ROOT);
        if (!hostLow.contains(".") || hostLow.isEmpty()) return null;
        if (hostLow.startsWith(".") || hostLow.endsWith(".")) return null;
        if (!hostLow.matches("[a-z0-9.\\-:\\[\\]]+")) return null;
        return (insecure ? "http://" : "https://") + s;
    }

    private static String normalize(String url) {
        if (url.startsWith("http://") || url.startsWith("https://")) return url;
        return "https://" + url;
    }

    private void showWarning(final ScamText.Result r, String url) {
        handler.post(() -> {
            try {
                dismiss();
                if (wm == null) wm = (WindowManager) getSystemService(WINDOW_SERVICE);
                boolean hold = "HOLD".equals(r.verdict);
                int accent = hold ? Color.parseColor("#FF5A66") : Color.parseColor("#F5B942");
                int accentBg = hold ? Color.parseColor("#3A1622") : Color.parseColor("#3A2C12");

                FrameLayout wrap = new FrameLayout(this);
                wrap.setPadding(dp(10), dp(46), dp(10), dp(10));

                LinearLayout card = new LinearLayout(this);
                card.setOrientation(LinearLayout.VERTICAL);
                GradientDrawable bg = new GradientDrawable();
                bg.setColor(COL_PANEL);
                bg.setCornerRadius(dp(18));
                bg.setStroke(dp(2), accent);
                card.setBackground(bg);
                card.setPadding(dp(16), dp(16), dp(16), dp(16));
                card.setElevation(dp(12));
                wrap.addView(card);

                TextView kicker = new TextView(this);
                kicker.setText(hold ? "HOLD" : "CHECK");
                kicker.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
                kicker.setTextColor(accent);
                kicker.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
                kicker.setLetterSpacing(0.12f);
                card.addView(kicker);

                String host = r.phone == null ? "" : r.phone;
                TextView title = new TextView(this);
                title.setText(hold ? "This site looks unsafe" : "Check this site before you continue");
                title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
                title.setTextColor(COL_TEXT);
                title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
                LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                tlp.topMargin = dp(4);
                card.addView(title, tlp);

                TextView site = new TextView(this);
                site.setText(host);
                site.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
                site.setTextColor(accent);
                LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                slp.topMargin = dp(2);
                card.addView(site, slp);

                int shown = 0;
                for (ScamText.Finding f : r.findings) {
                    if (shown >= 3) break;
                    shown++;
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                    rlp.topMargin = dp(10);
                    LinearLayout box = new LinearLayout(this);
                    box.setOrientation(LinearLayout.VERTICAL);
                    GradientDrawable rbg = new GradientDrawable();
                    rbg.setColor(accentBg);
                    rbg.setCornerRadius(dp(10));
                    box.setBackground(rbg);
                    box.setPadding(dp(10), dp(8), dp(10), dp(8));

                    TextView ft = new TextView(this);
                    ft.setText(f.title);
                    ft.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
                    ft.setTextColor(COL_TEXT);
                    ft.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
                    box.addView(ft);

                    TextView fa = new TextView(this);
                    fa.setText(f.advice);
                    fa.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
                    fa.setTextColor(COL_BODY);
                    LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                    alp.topMargin = dp(3);
                    box.addView(fa, alp);

                    row.addView(box, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
                    card.addView(row, rlp);
                }

                LinearLayout buttons = new LinearLayout(this);
                buttons.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                blp.topMargin = dp(14);

                Button back = new Button(this);
                back.setText("Leave this site");
                back.setAllCaps(false);
                back.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
                back.setTextColor(Color.WHITE);
                back.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
                GradientDrawable bbg = new GradientDrawable();
                bbg.setColors(new int[]{COL_BLUE, COL_BLUE_D});
                bbg.setCornerRadius(dp(14));
                back.setBackground(bbg);
                back.setPadding(dp(10), dp(12), dp(10), dp(12));
                back.setMinimumHeight(dp(48));
                back.setStateListAnimator(null);
                back.setOnClickListener(v -> {
                    dismiss();
                    performGlobalAction(GLOBAL_ACTION_BACK);
                });

                Button go = new Button(this);
                go.setText("Continue");
                go.setAllCaps(false);
                go.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
                go.setTextColor(COL_TEXT);
                go.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
                GradientDrawable gbg = new GradientDrawable();
                gbg.setColor(Color.parseColor("#132445"));
                gbg.setCornerRadius(dp(14));
                gbg.setStroke(dp(1), COL_LINE);
                go.setBackground(gbg);
                go.setPadding(dp(10), dp(12), dp(10), dp(12));
                go.setMinimumHeight(dp(48));
                go.setStateListAnimator(null);
                go.setOnClickListener(v -> dismiss());

                LinearLayout.LayoutParams l1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.4f);
                buttons.addView(back, l1);
                LinearLayout.LayoutParams l2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
                l2.leftMargin = dp(8);
                buttons.addView(go, l2);
                card.addView(buttons, blp);

                WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT,
                    WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN
                        | WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
                    PixelFormat.TRANSLUCENT);
                lp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
                wm.addView(wrap, lp);
                overlay = wrap;
            } catch (Exception ignored) {}
        });
    }

    private void dismiss() {
        if (overlay != null) {
            try { if (wm != null) wm.removeView(overlay); } catch (Exception ignored) {}
            overlay = null;
        }
    }

    private int dp(float v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
