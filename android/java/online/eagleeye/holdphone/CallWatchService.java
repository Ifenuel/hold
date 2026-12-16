package online.eagleeye.holdphone;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;
import android.telephony.PhoneStateListener;
import android.telephony.TelephonyManager;

public class CallWatchService extends Service {
    public static final String CHANNEL_ON = "hold_call_watch";
    public static final String CHANNEL_ALERT = "hold_call_alert";
    public static final int ID_ON = 4101, ID_ALERT = 4102;
    public static final String ACTION_CALL_STARTED = "online.eagleeye.holdphone.CALL_STARTED";
    private TelephonyManager tm;
    private PhoneStateListener listener;
    private boolean inCall = false;

    @Override public void onCreate() {
        super.onCreate();
        createChannels(this);
        startForeground(ID_ON, buildOn(this));
        tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
        listener = new PhoneStateListener() {
            @Override public void onCallStateChanged(int state, String number) {
                if (state == TelephonyManager.CALL_STATE_OFFHOOK && !inCall) {
                    inCall = true;
                    onCallStarted(number);
                } else if (state == TelephonyManager.CALL_STATE_IDLE && inCall) {
                    inCall = false;
                    cancelAlert();
                }
            }
        };
        try { tm.listen(listener, PhoneStateListener.LISTEN_CALL_STATE); } catch (SecurityException ignored) {}
    }

    private void onCallStarted(String number) {
        getSharedPreferences(SmsReceiver.PREFS, MODE_PRIVATE).edit()
            .putString("call_started_at", String.valueOf(System.currentTimeMillis()))
            .putString("call_number", number == null ? "" : number).apply();
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        open.putExtra("live_call", true);
        open.putExtra("phone", number == null ? "" : number);
        PendingIntent pi = PendingIntent.getActivity(this, 4102, open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(this, CHANNEL_ALERT) : new Notification.Builder(this);
        b.setSmallIcon(android.R.drawable.stat_sys_phone_call)
            .setContentTitle("Call in progress: check the words")
            .setContentText("Tap to put the call on speaker and let Hold listen.")
            .setAutoCancel(true).setContentIntent(pi)
            .setCategory(Notification.CATEGORY_CALL)
            .setVisibility(Notification.VISIBILITY_PUBLIC);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) b.setPriority(Notification.PRIORITY_HIGH);
        try { nm.notify(ID_ALERT, b.build()); } catch (SecurityException ignored) {}
        Intent local = new Intent(ACTION_CALL_STARTED);
        local.setPackage(getPackageName());
        sendBroadcast(local);
    }

    private void cancelAlert() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(ID_ALERT);
        } catch (Exception ignored) {}
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) { return START_STICKY; }

    @Override public void onDestroy() {
        try { if (tm != null && listener != null) tm.listen(listener, PhoneStateListener.LISTEN_NONE); } catch (Exception ignored) {}
        cancelAlert();
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    static void createChannels(Context c) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
        NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        NotificationChannel on = new NotificationChannel(CHANNEL_ON, "Hold call watch", NotificationManager.IMPORTANCE_LOW);
        on.setDescription("Shows while Hold watches for calls on this phone");
        nm.createNotificationChannel(on);
        NotificationChannel alert = new NotificationChannel(CHANNEL_ALERT, "Hold call alerts", NotificationManager.IMPORTANCE_HIGH);
        alert.setDescription("Tells you when a call starts so Hold can check the words");
        nm.createNotificationChannel(alert);
    }

    static Notification buildOn(Context c) {
        Intent open = new Intent(c, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(c, 4101, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(c, CHANNEL_ON) : new Notification.Builder(c);
        return b.setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Hold call watch is on")
            .setContentText("Hold checks the words when a call starts.")
            .setContentIntent(pi).setOngoing(true).build();
    }
}
