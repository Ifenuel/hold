package online.eagleeye.holdphone;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.provider.Telephony;
import android.telephony.SmsMessage;

public class SmsReceiver extends BroadcastReceiver {
    public static final String CHANNEL_ID = "hold_sms_alerts";
    public static final String PREFS = "hold_phone";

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
        String text = body.toString();
        if (text.trim().isEmpty()) return;
        ScamText.Result r = ScamText.analyze(text, "sms", sender);
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("last_alert", r.verdict + " | " + sender + " | " + text)
            .putLong("last_alert_at", System.currentTimeMillis()).apply();
        if ("OK".equals(r.verdict)) return;
        notify(context, r.verdict, sender, text, r);
    }

    private void notify(Context context, String verdict, String sender, String text, ScamText.Result r) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "Hold scam SMS alerts", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Alerts when Hold finds a possible scam SMS");
            nm.createNotificationChannel(ch);
        }
        Intent open = new Intent(context, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        open.putExtra("text", text);
        open.putExtra("kind", "sms");
        open.putExtra("phone", sender == null ? "" : sender);
        PendingIntent pi = PendingIntent.getActivity(context, (int) (System.currentTimeMillis() & 0x7fffffff), open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String title = "HOLD".equals(verdict) ? "HOLD: possible scam SMS" : "CHECK: verify this SMS";
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(context, CHANNEL_ID) : new Notification.Builder(context);
        b.setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText((sender == null || sender.isEmpty() ? "Unknown sender" : sender) + ": " + text)
            .setStyle(new Notification.BigTextStyle().bigText(ScamText.plainSummary(r)))
            .setAutoCancel(true).setContentIntent(pi);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) b.setPriority(Notification.PRIORITY_HIGH);
        try { nm.notify((int) (System.currentTimeMillis() & 0x7fffffff), b.build()); } catch (SecurityException ignored) {}
    }
}
