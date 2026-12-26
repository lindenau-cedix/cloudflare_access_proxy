package app.cfproxy.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import app.cfproxy.android.core.Proxy
import app.cfproxy.android.core.ProxySettings
import app.cfproxy.android.core.RouteServer
import java.util.concurrent.Executors

/**
 * Keeps the local ports open. A foreground service, because Android stops a
 * background app that holds a listener the user is relying on.
 */
class ProxyService : Service() {

    private val worker = Executors.newSingleThreadExecutor()

    @Volatile
    private var servers: List<RouteServer> = emptyList()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            notification(getString(R.string.status_starting)),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        worker.execute { startProxy() }
        return START_STICKY
    }

    private fun startProxy() {
        val store = RouteStore(applicationContext)
        val routes = try {
            store.resolved()
        } catch (e: IllegalArgumentException) {
            fail(e.message ?: getString(R.string.error_routes))
            return
        }
        val settings = ProxySettings(logRequests = store.logRequests)
        // The ports the old routes hold have to be free before the new ones bind.
        val previous = synchronized(this) {
            val old = servers
            servers = emptyList()
            old
        }
        previous.forEach { it.close() }
        val started = try {
            Proxy.start(routes, settings, LogBuffer.log)
        } catch (e: Exception) {
            fail(e.message ?: getString(R.string.error_bind))
            return
        }
        synchronized(this) { servers = started }
        val summary = started.map { it.listen to it.route.upstream.toString() }
        ProxyBus.post(ProxyState.Running(summary))
        notify(summary.joinToString("\n") { (listen, upstream) -> "$listen → $upstream" })
    }

    private fun fail(message: String) {
        ProxyBus.post(ProxyState.Failed(message))
        stopSelf()
    }

    private fun notification(text: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW),
        )
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, ProxyService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text.lineSequence().first())
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, getString(R.string.stop), stop)
            .build()
    }

    private fun notify(text: String) {
        try {
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
        } catch (e: SecurityException) {
            // Android 13+ without the notification permission: nothing to show.
        }
    }

    override fun onDestroy() {
        val running = synchronized(this) {
            val old = servers
            servers = emptyList()
            old
        }
        running.forEach { it.close() }
        worker.shutdownNow()
        ProxyBus.post(ProxyState.Stopped)
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "app.cfproxy.android.START"
        const val ACTION_STOP = "app.cfproxy.android.STOP"

        private const val CHANNEL_ID = "cfproxy-status"
        private const val NOTIFICATION_ID = 4711

        fun start(context: Context) {
            androidx.core.content.ContextCompat.startForegroundService(
                context,
                Intent(context, ProxyService::class.java).setAction(ACTION_START),
            )
        }

        fun stop(context: Context) {
            context.startService(Intent(context, ProxyService::class.java).setAction(ACTION_STOP))
        }
    }
}
