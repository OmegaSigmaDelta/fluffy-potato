package dev.zapret.android.core

/** От какой точки ClientHello / HTTP-запроса отсчитывается позиция разреза. */
enum class Anchor { START, SNI, SNI_MID, SNI_END }

data class Cut(val anchor: Anchor, val offset: Int = 0) {
    fun describe(): String = when (anchor) {
        Anchor.START -> "$offset"
        Anchor.SNI -> "sni" + if (offset != 0) "%+d".format(offset) else ""
        Anchor.SNI_MID -> "sni/2" + if (offset != 0) "%+d".format(offset) else ""
        Anchor.SNI_END -> "sni.end" + if (offset != 0) "%+d".format(offset) else ""
    }
}

/**
 * Стратегия обхода, которую можно выполнить БЕЗ root: только обычные сокеты и TTL/OOB.
 *  - cuts       — на каких позициях разрезать первый пакет (TCP-сегменты);
 *  - tlsRecord  — дополнительно разбить TLS-запись на две;
 *  - disorder   — первый сегмент уходит с TTL=1 и доходит позже остальных (ядро переотправит его само);
 *  - oob        — после первого сегмента отправить байт срочных данных (MSG_OOB);
 *  - udpFake    — перед первым STUN/Discord-датаграммой отправить несколько «пустых» (как fake в zapret).
 */
data class DesyncStrategy(
    val id: String,
    val title: String,
    val cuts: List<Cut> = emptyList(),
    val tlsRecord: Cut? = null,
    val disorder: Boolean = false,
    val oob: Boolean = false,
    val udpFake: Boolean = true,
    val delayMs: Long = 3,
) {
    val isNone: Boolean get() = cuts.isEmpty() && tlsRecord == null && !oob

    /** Подпись без id/названия — для удаления дублей. */
    fun signature(): DesyncStrategy = copy(id = "", title = "")

    fun describe(): String {
        if (isNone) return "без изменений"
        val parts = ArrayList<String>()
        if (cuts.isNotEmpty()) parts += (if (disorder) "disorder@" else "split@") + cuts.joinToString(",") { it.describe() }
        if (tlsRecord != null) parts += "tlsrec@" + tlsRecord.describe()
        if (oob) parts += "oob"
        return parts.joinToString(" + ")
    }
}

object Presets {
    val NONE = DesyncStrategy("none", "Без обхода (контроль)", udpFake = false)

    private fun sniMid() = Cut(Anchor.SNI_MID)

    /** Порядок = порядок проверки в автоподборе: сначала самые быстрые и безопасные. */
    val ALL: List<DesyncStrategy> = listOf(
        DesyncStrategy("split-sni", "Разрез на SNI", cuts = listOf(sniMid())),
        DesyncStrategy("split-2", "Разрез на 2-м байте", cuts = listOf(Cut(Anchor.START, 2))),
        DesyncStrategy("tlsrec-sni", "TLS-записи по SNI", tlsRecord = sniMid()),
        DesyncStrategy("tlsrec-sni-split", "TLS-записи + разрез", tlsRecord = sniMid(), cuts = listOf(sniMid())),
        DesyncStrategy("split-1", "Разрез на 1-м байте", cuts = listOf(Cut(Anchor.START, 1))),
        DesyncStrategy("split-multi", "Разрез на 1 и SNI", cuts = listOf(Cut(Anchor.START, 1), sniMid())),
        DesyncStrategy("oob-1", "Разрез на 1 + OOB", cuts = listOf(Cut(Anchor.START, 1)), oob = true),
        DesyncStrategy("disorder-sni", "Disorder на SNI", cuts = listOf(sniMid()), disorder = true),
        DesyncStrategy("disorder-2", "Disorder на 2-м байте", cuts = listOf(Cut(Anchor.START, 2)), disorder = true),
        DesyncStrategy("disorder-tlsrec", "Disorder + TLS-записи", tlsRecord = sniMid(), cuts = listOf(sniMid()), disorder = true),
    )

    val DEFAULT: DesyncStrategy = ALL.first()
}

/**
 * Переводит стратегию Flowseal (аргументы winws) в ближайшую стратегию, выполнимую без root.
 * fake / fooling / seqovl / TTL-трюки требуют сырых пакетов, поэтому на Android без root они не воспроизводятся:
 * такие стратегии пропускаются (возвращается null).
 */
object FlowsealMapper {
    private val SPLIT_MODES = setOf("multisplit", "split", "split2", "fakedsplit")
    private val DISORDER_MODES = setOf("multidisorder", "disorder", "disorder2", "fakeddisorder")

    private fun portsContain(arg: String, port: Int): Boolean =
        arg.substringAfter('=').split(',').any { t ->
            val r = t.trim().split('-')
            val a = r[0].toIntOrNull()
            val b = r.getOrNull(1)?.toIntOrNull() ?: a
            a != null && b != null && port in a..b
        }

    private fun parseCut(tok: String): Cut? {
        val t = tok.trim().lowercase()
        t.toIntOrNull()?.let { return if (it >= 1) Cut(Anchor.START, it) else null }
        return when (t) {
            "midsld" -> Cut(Anchor.SNI_MID)
            "sniext", "host", "sld" -> Cut(Anchor.SNI)
            "endhost", "endsld" -> Cut(Anchor.SNI_END)
            else -> null
        }
    }

    fun map(fileName: String, p: StrategyParser.Parsed): DesyncStrategy? {
        val groups = ArrayList<List<String>>()
        var cur = ArrayList<String>()
        for (a in p.args) {
            if (a == "--new") { groups += cur; cur = ArrayList() } else cur += a
        }
        groups += cur

        val tls = groups.firstOrNull { g -> g.any { it.startsWith("--filter-tcp=") && portsContain(it, 443) } } ?: return null
        val modes = tls.firstOrNull { it.startsWith("--dpi-desync=") }?.substringAfter('=')?.split(',') ?: return null
        val disorder = modes.any { it in DISORDER_MODES }
        val split = disorder || modes.any { it in SPLIT_MODES }
        val tlsrec = modes.contains("tlsrec")
        if (!split && !tlsrec) return null

        var cuts = emptyList<Cut>()
        if (split) {
            val raw = tls.firstOrNull { it.startsWith("--dpi-desync-split-pos=") }?.substringAfter('=')?.split(',')
            cuts = raw?.mapNotNull { parseCut(it) }?.take(3)?.takeIf { it.isNotEmpty() } ?: listOf(Cut(Anchor.START, 2))
        }
        val udpFake = groups.any { g ->
            g.any { it.startsWith("--filter-udp=") && portsContain(it, 50000) } &&
                g.any { it.startsWith("--dpi-desync=") && it.contains("fake") }
        }
        val base = fileName.removeSuffix(".bat")
        val st = DesyncStrategy(
            id = "bat:$fileName",
            title = base,
            cuts = cuts,
            tlsRecord = if (tlsrec) Cut(Anchor.SNI_MID) else null,
            disorder = disorder,
            udpFake = udpFake,
        )
        return st.copy(title = "$base ≈ ${st.describe()}")
    }
}
