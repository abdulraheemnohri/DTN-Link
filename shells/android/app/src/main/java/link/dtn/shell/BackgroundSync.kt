package link.dtn.shell

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import kotlin.concurrent.thread

/**
 * Phase 35 background sync: an alarm-chained poll of the real FFI
 * inbox while the app is backgrounded, with at most one summary
 * notification per sync for messages the user has not been told about
 * yet. Every sync opens the real node database through DtnFfi (the
 * same engine the UI drives) — nothing is stubbed.
 *
 * Scheduling is a chain, not a repeating alarm: every completed sync
 * (and every boot) schedules the next one with
 * SyncPolicy.nextIntervalSeconds, so failure backoff and
 * foreground/background cadence changes take effect immediately.
 */
object BackgroundSync {
    const val CHANNEL_ID = "dtn_messages"
    const val NOTIFICATION_ID = 1
    const val NODE_NUMBER = 1L
    const val DB_NAME = "node.db"

    private const val PREFS = "dtn_sync"
    private const val KEY_LAST_NOTIFIED = "last_notified_message_id"
    private const val KEY_FAILURES = "consecutive_failures"
    private const val KEY_FOREGROUND = "app_in_foreground"

    val policy = SyncPolicy()

    // ---- persisted sync state -----------------------------------------

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun lastNotifiedMessageId(context: Context): Long? {
        val p = prefs(context)
        return if (p.contains(KEY_LAST_NOTIFIED)) p.getLong(KEY_LAST_NOTIFIED, 0L) else null
    }

    fun consecutiveFailures(context: Context): Int =
        prefs(context).getInt(KEY_FAILURES, 0)

    fun appInForeground(context: Context): Boolean =
        prefs(context).getBoolean(KEY_FOREGROUND, true)

    fun setForeground(context: Context, foreground: Boolean) {
        prefs(context).edit().putBoolean(KEY_FOREGROUND, foreground).apply()
    }

    private fun recordSuccess(context: Context, watermark: Long?) {
        val e = prefs(context).edit().putInt(KEY_FAILURES, 0)
        if (watermark != null) e.putLong(KEY_LAST_NOTIFIED, watermark)
        e.apply()
    }

    private fun recordFailure(context: Context) {
        prefs(context).edit().putInt(KEY_FAILURES, consecutiveFailures(context) + 1).apply()
    }

    // ---- one sync ------------------------------------------------------

    /**
     * One background poll; returns the seconds until the next sync.
     * A failure never throws out of here — the chain always continues,
     * with backoff.
     */
    fun runSyncOnce(context: Context): Long {
        val foreground = appInForeground(context)
        try {
            DtnFfi.open(
                nodeNumber = NODE_NUMBER,
                dbPath = context.getDatabasePath(DB_NAME).absolutePath,
                strategy = Native.STRATEGY_EPIDEMIC,
            ).use { app ->
                val fresh = app.poll()
                val previous = lastNotifiedMessageId(context)
                val plan = SyncPlanner.plan(previous, foreground, fresh)
                if (plan != null) {
                    Notifier.ensureChannel(context)
                    Notifier.post(context, plan)
                }
                recordSuccess(context, SyncPlanner.nextWatermark(previous, fresh))
            }
        } catch (e: Exception) {
            recordFailure(context)
        }
        return policy.nextIntervalSeconds(foreground, consecutiveFailures(context))
    }
}

/** Notification channel creation and posting (minSdk 26: always modern). */
object Notifier {
    fun ensureChannel(context: Context) {
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (mgr.getNotificationChannel(BackgroundSync.CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                BackgroundSync.CHANNEL_ID,
                "New messages",
                NotificationManager.IMPORTANCE_DEFAULT,
            )
            channel.description = "Messages delivered while the app was closed"
            mgr.createNotificationChannel(channel)
        }
    }

    fun post(context: Context, plan: SyncNotification) {
        val tapIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentIntent = PendingIntent.getActivity(
            context, 0, tapIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = Notification.Builder(context, BackgroundSync.CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_email)
            .setContentTitle(plan.title)
            .setContentText(if (plan.preview != null) plan.preview else plan.text)
            .setAutoCancel(true)
            .setContentIntent(contentIntent)
        if (plan.preview != null) {
            builder.setStyle(
                Notification.BigTextStyle().bigText(plan.text + "\n" + plan.preview),
            )
        }
        try {
            val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            mgr.notify(BackgroundSync.NOTIFICATION_ID, builder.build())
        } catch (e: SecurityException) {
            // POST_NOTIFICATIONS denied (Android 13+): the sync itself
            // still ran; only the alert is silenced.
        }
    }
}

/** Alarm-chain scheduling over AlarmManager.setAndAllowWhileIdle. */
object SyncScheduler {
    private const val REQUEST_CODE = 1001

    private fun pending(context: Context): PendingIntent =
        PendingIntent.getBroadcast(
            context, REQUEST_CODE, Intent(context, SyncReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

    /** (Re)arm the next background sync [secondsFromNow] from now. */
    fun schedule(context: Context, secondsFromNow: Long) {
        val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        am.setAndAllowWhileIdle(
            AlarmManager.ELAPSED_REALTIME_WAKEUP,
            SystemClock.elapsedRealtime() + secondsFromNow * 1000,
            pending(context),
        )
    }

    fun cancel(context: Context) {
        val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        am.cancel(pending(context))
    }

    /** App in the foreground: pause alarm syncs (the UI polls instead). */
    fun onAppForeground(context: Context) {
        BackgroundSync.setForeground(context, true)
        cancel(context)
    }

    /** App in the background: start/continue the alarm chain. */
    fun onAppBackground(context: Context) {
        BackgroundSync.setForeground(context, false)
        schedule(
            context,
            BackgroundSync.policy.nextIntervalSeconds(
                false,
                BackgroundSync.consecutiveFailures(context),
            ),
        )
    }
}

/** Fired by the alarm chain; runs one sync and chains the next alarm. */
class SyncReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val result = goAsync()
        val appContext = context.applicationContext
        thread {
            try {
                val next = BackgroundSync.runSyncOnce(appContext)
                SyncScheduler.schedule(appContext, next)
            } finally {
                result.finish()
            }
        }
    }
}

/** Re-arms the sync chain after a reboot (state lives in prefs). */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        SyncScheduler.onAppBackground(context.applicationContext)
    }
}
