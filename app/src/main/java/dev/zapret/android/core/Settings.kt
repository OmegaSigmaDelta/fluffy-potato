package dev.zapret.android.core

import android.content.Context
import java.io.File

enum class IpsetMode(val title: String) { NONE("none"), LOADED("loaded"), ANY("any") }

/** Пути к файлам внутри приватной папки приложения. */
class ZPaths(ctx: Context) {
    val root: File = File(ctx.filesDir, "zapret")
    val strategies = File(root, "strategies")
    val lists = File(root, "lists")
    val userHostlist = File(lists, "list-general-user.txt")
}

class Settings(ctx: Context) {
    private val sp = ctx.applicationContext.getSharedPreferences("zapret", Context.MODE_PRIVATE)

    /** id выбранной вручную стратегии (см. [Presets] и "bat:<файл>" для стратегий Flowseal). */
    var strategy: String
        get() = sp.getString("strategy_id", Presets.DEFAULT.id)!!
        set(v) = sp.edit().putString("strategy_id", v).apply()

    /** Подбирать стратегию автоматически под текущую сеть. */
    var autoSelect: Boolean
        get() = sp.getBoolean("autoSelect", true)
        set(v) = sp.edit().putBoolean("autoSelect", v).apply()

    var gameFilter: Boolean
        get() = sp.getBoolean("gameFilter", false)
        set(v) = sp.edit().putBoolean("gameFilter", v).apply()

    var ipsetMode: IpsetMode
        get() = runCatching { IpsetMode.valueOf(sp.getString("ipsetMode", "NONE")!!) }.getOrDefault(IpsetMode.NONE)
        set(v) = sp.edit().putString("ipsetMode", v.name).apply()

    var autostart: Boolean
        get() = sp.getBoolean("autostart", false)
        set(v) = sp.edit().putBoolean("autostart", v).apply()

    /** Был ли обход включён пользователем (для автозапуска после перезагрузки). */
    var enabled: Boolean
        get() = sp.getBoolean("enabled", false)
        set(v) = sp.edit().putBoolean("enabled", v).apply()

    var strategiesVersion: String?
        get() = sp.getString("strategiesVersion", null)
        set(v) = sp.edit().putString("strategiesVersion", v).apply()

    // ---- результаты автоподбора по типу сети (wifi / cell / other)

    private val TUNE_TTL_MS = 3 * 24 * 3600 * 1000L

    fun tunedId(network: String): String? {
        val v = sp.getString("tuned_$network", null) ?: return null
        val id = v.substringBeforeLast('|')
        val ts = v.substringAfterLast('|').toLongOrNull() ?: return null
        return if (System.currentTimeMillis() - ts < TUNE_TTL_MS) id else null
    }

    fun setTuned(network: String, id: String?) {
        sp.edit().apply {
            if (id == null) remove("tuned_$network") else putString("tuned_$network", "$id|${System.currentTimeMillis()}")
        }.apply()
    }
}
