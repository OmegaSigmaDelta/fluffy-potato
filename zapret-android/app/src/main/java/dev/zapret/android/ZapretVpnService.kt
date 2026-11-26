package dev.zapret.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import dev.zapret.android.core.Doh
import dev.zapret.android.core.LogBus
import dev.zapret.android.core.Protector
import dev.zapret.android.core.TunEngine
import dev.zapret.android.core.ZapretController
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.net.Socket

/**
 * Локальный VPN без root: весь IPv4-трафик попадает в TUN, где [TunEngine] применяет стратегию обхода DPI.
 * Данные не уходят ни на какие сторонние серверы — «VPN» нужен только как способ перехватить пакеты.
 */
class ZapretVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "dev.zapret.android.STOP"
        private const val CHANNEL = "zapret"
        private const val NOTIF_ID = 1

        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> = _running

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, ZapretVpnService::class.java))
        }
    }

    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var engine: TunEngine? = null
    @Volatile private var cancelled = false
    private var worker: Thread? = null

    private val protector = object : Protector {
        override fun protect(s: Socket) {
            if (!this@ZapretVpnService.protect(s)) throw IOException("protect() не удался")
        }

        override fun protect(s: DatagramSocket) {
            if (!this@ZapretVpnService.protect(s)) throw IOException("protect() не удался")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            ZapretController(this).stop()
            return START_NOT_STICKY
        }
        showForeground("Запуск…")
        if (worker?.isAlive != true) {
            worker = Thread({ runVpn() }, "zapret-vpn").also { it.start() }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // пользователь отозвал разрешение VPN или включил другой VPN
        ZapretController(this).settings.enabled = false
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        cancelled = true
        shutdown()
        super.onDestroy()
    }

    private fun shutdown() {
        _running.value = false
        engine?.stop()
        engine = null
        runCatching { tun?.close() }
        tun = null
    }

    private fun runVpn() {
        val ctl = ZapretController(this)
        try {
            // Подбор стратегии идёт ДО поднятия VPN, чтобы пробные соединения шли напрямую.
            val strategy = ctl.resolveStrategy { LogBus.log(it) }
            if (cancelled) return
            val policy = ctl.loadPolicy()

            val builder = Builder()
                .setSession("Zapret")
                .setMtu(1500)
                .addAddress("10.77.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")
                .setBlocking(true)
            try {
                builder.addDisallowedApplication(packageName) // наш собственный трафик (загрузка списков) идёт напрямую
            } catch (e: PackageManager.NameNotFoundException) {
            }
            val pfd = builder.establish() ?: throw IllegalStateException("Не удалось создать VPN-интерфейс: нет разрешения")
            tun = pfd

            val eng = TunEngine(
                FileInputStream(pfd.fileDescriptor),
                FileOutputStream(pfd.fileDescriptor),
                protector,
                policy,
                strategy,
                Doh(protector),
                ctl.settings.gameFilter,
            )
            engine = eng
            _running.value = true
            showForeground("Стратегия: ${strategy.title}")
            LogBus.log("Обход запущен ✔ Стратегия: ${strategy.title} (${strategy.describe()}), доменов в списках: ${policy.domainCount}")
            eng.run() // блокируется до остановки
        } catch (e: Exception) {
            LogBus.log("✖ ${e.message ?: e.javaClass.simpleName}")
        } finally {
            shutdown()
            stopForegroundCompat()
            stopSelf()
            LogBus.log("Обход остановлен")
        }
    }

    // ---------------------------------------------------------------- уведомление

    private fun showForeground(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Zapret", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, ZapretVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val n = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle("Zapret")
            .setContentText(text)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(Icon.createWithResource(this, R.drawable.ic_tile), "Остановить", stop).build())
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }
}
