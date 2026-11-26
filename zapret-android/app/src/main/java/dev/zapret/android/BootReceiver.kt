package dev.zapret.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import dev.zapret.android.core.ZapretController

/** Автозапуск после загрузки: поднимает VPN, если пользователь включил автозапуск и обход был активен. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val ctl = ZapretController(context)
        if (!ctl.settings.autostart || !ctl.settings.enabled) return
        if (VpnService.prepare(context) != null) {
            // разрешение VPN отозвано — без участия пользователя не запустить
            Log.w("Zapret", "Автозапуск пропущен: нет разрешения VPN")
            return
        }
        try {
            ctl.start()
        } catch (e: Exception) {
            Log.e("Zapret", "Автозапуск не удался: ${e.message}")
        }
    }
}
