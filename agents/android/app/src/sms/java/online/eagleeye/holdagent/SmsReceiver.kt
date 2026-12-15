package online.eagleeye.holdagent

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Telephony

// This receiver is compiled only in the optional sms flavor. The standard flavor has no SMS permissions.
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        val body = messages.joinToString(" ") { it.messageBody ?: "" }
        if (body.isBlank()) return
        val verdict = SmsRules.analyze(body)
        if (verdict.level == "OK") return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(NotificationChannel("hold_sms", "Hold SMS alerts", NotificationManager.IMPORTANCE_HIGH))
        }
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(context, "hold_sms")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Hold: ${verdict.level} SMS")
            .setContentText(verdict.reason)
            .setAutoCancel(true).setContentIntent(open).build()
        nm.notify((System.currentTimeMillis() % 100000).toInt(), n)
    }
}
