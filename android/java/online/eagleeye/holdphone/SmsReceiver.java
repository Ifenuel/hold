package online.eagleeye.holdphone;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Telephony;
import android.telephony.SmsMessage;

import org.json.JSONArray;
import org.json.JSONObject;

public class SmsReceiver extends BroadcastReceiver {
    public static final String CHANNEL_ID = "hold_sms_alerts";
    public static final String PREFS = "hold_phone";
    public static final String ACTION_NEW_ALERT = "online.eagleeye.holdphone.NEW_ALERT";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Telephony.Sms.Intents.SMS_RECEIVED_ACTION.equals(intent.getAction())) return;
        SmsMessage[] msgs = Telephony.Sms.Intents.getMessagesFromIntent(intent);
        if (msgs == null || msgs.length == 0) return;
        StringBuilder body = new StringBuilder();
        String sender = "";
        for (SmsMessage m : msgs) {
            if (m == null) continue;
            if (sender.isEmpty() && m.getOriginatingAddress() != null) sender = m.getOriginatingAddress();
            if (m.getMessageBody() != null) body.append(m.getMessageBody());
        }
        handleMessage(context, sender, body.toString());
    }

    /** Shared by the SMS broadcast and the unit tests. */
    static void handleMessage(Context context, String sender, String text) {
        if (text == null || text.trim().isEmpty()) return;
        ScamText.Result r = ScamText.analyze(text, "sms", sender);
        long now = System.currentTimeMillis();
        SharedPreferences sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        sp.edit().putString("last_alert", r.verdict + " | " + sender + " | " + text)
            .putLong("last_alert_at", now).apply();
        if ("OK".equals(r.verdict)) return;
        String reason = ScamText.reasonLine(r);
        ensureChannel(context);
        int nid = (int) (now & 0x7fffffff);
        String title = "HOLD".equals(r.verdict) ? "HOLD: possible scam SMS" : "CHECK: verify this SMS";
        String preview = (sender == null || sender.isEmpty() ? "Unknown sender" : sender) + ": " + text;
        // Keep a local copy so the app can list and delete each alert.
        try {
            JSONArray live = new JSONArray(sp.getString("live_items", "[]"));
            JSONObject it = new JSONObject();
            it.put("verdict", r.verdict); it.put("sender", sender == null ? "" : sender);
            it.put("body", text); it.put("reason", reason); it.put("kind", "sms"); it.put("time", now);
            live.put(it);
            while (live.length() > 200) live.remove(0);
            JSONArray log = new JSONArray(sp.getString("notif_log", "[]"));
            JSONObject n = new JSONObject();
            n.put("id", nid); n.put("title", title); n.put("text", preview);
            n.put("time", now); n.put("verdict", r.verdict); n.put("body", text);
            n.put("sender", sender == null ? "" : sender); n.put("reason", reason);
            log.put(n);
            while (log.length() > 200) log.remove(0);
            sp.edit().putString("live_items", live.toString())
                .putString("notif_log", log.toString())
                .putString("last_notif_id", String.valueOf(nid)).apply();
        } catch (Exception ignored) {}
        if (canNotify(context)) notify(context, nid, title, preview, r);
        Intent local = new Intent(ACTION_NEW_ALERT);
        local.setPackage(context.getPackageName());
        context.sendBroadcast(local);
    }

    static boolean canNotify(Context context) {
        return Build.VERSION.SDK_INT < 33 || context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
    }

    static void ensureChannel(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (nm.getNotificationChannel(CHANNEL_ID) != null) return;
        NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "Hold scam SMS alerts", NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription("Alerts when Hold finds a possible scam SMS");
        ch.enableVibration(true);
        ch.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        nm.createNotificationChannel(ch);
    }

    static void notify(Context context, int nid, String title, String preview, ScamText.Result r) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        Intent open = new Intent(context, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(context, nid, open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(context, CHANNEL_ID) : new Notification.Builder(context);
        b.setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(preview)
            .setStyle(new Notification.BigTextStyle().bigText(ScamText.plainSummary(r)))
            .setAutoCancel(true).setContentIntent(pi);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) b.setPriority(Notification.PRIORITY_HIGH);
        try { nm.notify(nid, b.build()); } catch (SecurityException ignored) {}
    }

    static void cancel(Context context, int nid) {
        try {
            NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(nid);
        } catch (Exception ignored) {}
    }
}
