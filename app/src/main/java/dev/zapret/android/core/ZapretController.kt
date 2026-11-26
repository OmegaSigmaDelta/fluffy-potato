package dev.zapret.android.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import dev.zapret.android.ZapretVpnService
import java.io.File

/** Связывает настройки, стратегии, автоподбор и VPN-сервис. Методы блокирующие — вызывать не из UI-потока. */
class ZapretController(ctx: Context) {
    private val ctx = ctx.applicationContext
    val paths = ZPaths(this.ctx)
    val settings = Settings(this.ctx)
    val updater = Updater(paths, settings)

    class Candidates(val list: List<DesyncStrategy>, val flowsealTotal: Int, val flowsealMapped: Int)

    // ---------------------------------------------------------------- стратегии

    fun flowsealFiles(): List<String> =
        paths.strategies.listFiles { f -> f.name.endsWith(".bat", true) }
            ?.map { it.name }
            ?.sortedWith(compareBy<String> { sortKey(it).first }.thenBy { sortKey(it).second }.thenBy { it })
            ?: emptyList()

    /** general.bat первым, затем ALT, ALT2…ALT13 по номеру, затем остальные. */
    private fun sortKey(n: String): Pair<Int, Int> {
        if (n.equals("general.bat", true)) return 0 to 0
        val m = Regex("\\(ALT(\\d*)\\)").find(n)
        if (m != null) return 1 to (m.groupValues[1].toIntOrNull() ?: 1)
        return 2 to 0
    }

    fun parseBat(file: String): StrategyParser.Parsed {
        val game = if (settings.gameFilter) "1024-65535" else "12"
        val vars = mapOf(
            "BIN" to paths.root.absolutePath + "/bin/",
            "LISTS" to paths.lists.absolutePath + "/",
            "~dp0" to paths.root.absolutePath + "/",
            "GameFilter" to game,
            "GameFilterTCP" to game,
            "GameFilterUDP" to game,
        )
        return StrategyParser.parse(StrategyParser.displayName(file), File(paths.strategies, file).readText(), vars)
    }

    /** Встроенные стратегии + то, что удалось перевести из стратегий Flowseal (без дублей). */
    fun candidates(): Candidates {
        val seen = HashSet<DesyncStrategy>()
        val out = ArrayList<DesyncStrategy>()
        for (p in Presets.ALL) if (seen.add(p.signature())) out += p
        val files = flowsealFiles()
        var mapped = 0
        for (f in files) {
            val st = runCatching { FlowsealMapper.map(f, parseBat(f)) }.getOrNull() ?: continue
            mapped++
            if (seen.add(st.signature())) out += st
        }
        return Candidates(out, files.size, mapped)
    }

    fun findStrategy(id: String?): DesyncStrategy? =
        if (id == null) null else (if (id == Presets.NONE.id) Presets.NONE else candidates().list.firstOrNull { it.id == id })

    // ---------------------------------------------------------------- сеть и автоподбор

    fun networkKey(): String {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val caps = cm?.getNetworkCapabilities(cm.activeNetwork) ?: return "none"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cell"
            else -> "other"
        }
    }

    fun tunedStrategy(): DesyncStrategy? = findStrategy(settings.tunedId(networkKey()))

    private fun userDomains(): List<String> =
        paths.userHostlist.takeIf { it.exists() }?.readLines()?.map { it.trim() }
            ?.filter { it.isNotEmpty() && it != Updater.PLACEHOLDER_DOMAIN && !it.startsWith("#") }
            ?.take(3) ?: emptyList()

    /** Прогоняет кандидатов по целевым сайтам и запоминает лучшего для текущего типа сети. VPN при этом должен быть выключен. */
    fun tune(progress: (String) -> Unit): DesyncStrategy? {
        val cands = candidates()
        progress("Кандидатов: ${cands.list.size} (Flowseal: переведено ${cands.flowsealMapped} из ${cands.flowsealTotal})")
        val net = networkKey()
        val res = AutoTuner(Doh(null), null).run(cands.list, userDomains(), progress)
        val best = res.best
        if (best == null) {
            settings.setTuned(net, null)
            progress("✖ Ни одна стратегия не открыла сайты. Возможно, провайдер использует более жёсткую блокировку.")
        } else {
            settings.setTuned(net, best.id)
            progress("✔ Выбрано для сети «$net»: ${best.title}")
        }
        return best
    }

    /** Стратегия для запуска: ручная или автоподобранная (при необходимости запускает подбор). */
    fun resolveStrategy(progress: (String) -> Unit): DesyncStrategy {
        if (!settings.autoSelect) {
            return findStrategy(settings.strategy) ?: Presets.DEFAULT
        }
        tunedStrategy()?.let { return it }
        progress("Автоподбор стратегии для текущей сети…")
        return tune(progress) ?: Presets.DEFAULT
    }

    fun loadPolicy(): HostPolicy = HostPolicy.load(paths, settings.ipsetMode)

    // ---------------------------------------------------------------- запуск

    fun isRunning(): Boolean = ZapretVpnService.running.value

    fun start() {
        updater.prepareLists()
        settings.enabled = true
        ZapretVpnService.start(ctx)
    }

    fun stop() {
        settings.enabled = false
        ctx.stopService(android.content.Intent(ctx, ZapretVpnService::class.java))
    }

    /** Перезапуск с новыми настройками. */
    fun restart() {
        ctx.stopService(android.content.Intent(ctx, ZapretVpnService::class.java))
        val t0 = System.currentTimeMillis()
        while (ZapretVpnService.running.value && System.currentTimeMillis() - t0 < 4000) Thread.sleep(100)
        start()
    }

    // ---------------------------------------------------------------- свои домены

    fun readUserHostlist(): String =
        paths.userHostlist.takeIf { it.exists() }?.readText()?.lines()
            ?.filter { it.isNotBlank() && it.trim() != Updater.PLACEHOLDER_DOMAIN }
            ?.joinToString("\n") ?: ""

    fun writeUserHostlist(text: String) {
        paths.lists.mkdirs()
        val lines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }
        paths.userHostlist.writeText((if (lines.isEmpty()) listOf(Updater.PLACEHOLDER_DOMAIN) else lines).joinToString("\n") + "\n")
    }
}
