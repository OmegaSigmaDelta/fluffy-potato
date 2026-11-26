package dev.zapret.android.core

/**
 * Превращает Windows-стратегию Flowseal (general*.bat с вызовом winws.exe)
 * в набор аргументов для nfqws (Linux/Android-версия того же движка zapret).
 *
 * winws и nfqws разделяют почти все опции. Отличаются только:
 *  - --wf-tcp / --wf-udp (фильтр WinDivert) -> на Android это порты для правил iptables;
 *  - --wf-* / --ssid-filter / --nlm-filter -> только Windows, выбрасываются.
 */
object StrategyParser {

    data class Parsed(
        val name: String,
        val tcpPorts: List<String>,
        val udpPorts: List<String>,
        val args: List<String>,
        val dropped: List<String>,
    )

    private val WINDOWS_ONLY_PREFIXES = listOf("--wf-", "--ssid-filter", "--nlm-filter")

    fun displayName(fileName: String): String = fileName.removeSuffix(".bat")

    /**
     * @param vars значения переменных bat-файла: BIN, LISTS, GameFilterTCP, GameFilterUDP, GameFilter, ~dp0.
     *             Пути должны заканчиваться на '/'.
     */
    fun parse(name: String, batText: String, vars: Map<String, String>): Parsed {
        val joined = joinContinuations(batText)
        val cmdLine = joined.lineSequence().firstOrNull { it.contains("winws.exe", ignoreCase = true) }
            ?: throw IllegalArgumentException("В «$name» не найден вызов winws.exe")

        val idx = cmdLine.indexOf("winws.exe", ignoreCase = true)
        var rest = cmdLine.substring(idx + "winws.exe".length)
        if (rest.startsWith("\"")) rest = rest.substring(1)

        val tokens = tokenize(substitute(rest, vars))

        val tcp = LinkedHashSet<String>()
        val udp = LinkedHashSet<String>()
        val args = ArrayList<String>()
        val dropped = ArrayList<String>()

        for (t in tokens) {
            when {
                t.startsWith("--wf-tcp=") -> tcp += splitPorts(t.substringAfter('='))
                t.startsWith("--wf-udp=") -> udp += splitPorts(t.substringAfter('='))
                WINDOWS_ONLY_PREFIXES.any { t.startsWith(it) } -> dropped += t
                else -> args += t
            }
        }
        // Пустые фильтры портов ломают nfqws: "--filter-tcp=" без значения
        val cleaned = args.filterNot { it.endsWith("=") && it.startsWith("--filter-") }
        return Parsed(name, tcp.toList(), udp.toList(), cleaned, dropped)
    }

    /** Склеивает строки, оканчивающиеся на '^' (перенос строки в cmd). */
    internal fun joinContinuations(text: String): String {
        val sb = StringBuilder()
        for (raw in text.lines()) {
            val line = raw.trimEnd('\r', ' ', '\t')
            if (line.endsWith("^")) sb.append(line, 0, line.length - 1).append(' ')
            else sb.append(line).append('\n')
        }
        return sb.toString()
    }

    private val VAR_RE = Regex("%([A-Za-z_][A-Za-z0-9_]*)%")

    /** Подставляет %NAME% (без учёта регистра, как cmd; неизвестные — пустая строка) и %~dp0. */
    internal fun substitute(s: String, vars: Map<String, String>): String {
        val lower = vars.mapKeys { it.key.lowercase() }
        val dp0 = s.replace("%~dp0", lower["~dp0"] ?: "")
        val out = VAR_RE.replace(dp0) { m -> lower[m.groupValues[1].lowercase()] ?: "" }
        return out.replace('\\', '/')
    }

    /** Разбивает командную строку по пробелам, учитывая кавычки; кавычки удаляет. */
    internal fun tokenize(s: String): List<String> {
        val res = ArrayList<String>()
        val cur = StringBuilder()
        var inQ = false
        var has = false
        for (c in s) {
            when {
                c == '"' -> { inQ = !inQ; has = true }
                c.isWhitespace() && !inQ -> {
                    if (has || cur.isNotEmpty()) res += cur.toString()
                    cur.clear(); has = false
                }
                else -> { cur.append(c); has = true }
            }
        }
        if (has || cur.isNotEmpty()) res += cur.toString()
        return res.filter { it.isNotEmpty() }
    }

    internal fun splitPorts(v: String): List<String> =
        v.split(',').map { it.trim() }.filter { it.isNotEmpty() && it.all { ch -> ch.isDigit() || ch == '-' } }
}
