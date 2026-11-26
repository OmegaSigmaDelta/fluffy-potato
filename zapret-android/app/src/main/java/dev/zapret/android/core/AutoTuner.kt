package dev.zapret.android.core

import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Автоподбор стратегии: для каждого кандидата отправляет настоящий TLS ClientHello на целевые сайты
 * (YouTube, Discord …) именно так, как это сделает движок, и ждёт ServerHello. Если DPI режет по SNI,
 * соединение сбрасывается или молчит — стратегия не проходит.
 * Проверка идёт без VPN и без root: обычными сокетами.
 */
class AutoTuner(private val doh: Doh, private val protector: Protector?) {

    data class Target(val host: String, val label: String)
    data class Score(val strategy: DesyncStrategy, val ok: Int, val total: Int, val avgMs: Long)
    data class Result(val best: DesyncStrategy?, val scores: List<Score>, val baselineOk: Int, val total: Int)

    companion object {
        val TARGETS = listOf(
            Target("www.youtube.com", "YouTube"),
            Target("i.ytimg.com", "YouTube (картинки)"),
            Target("redirector.googlevideo.com", "YouTube (видео)"),
            Target("discord.com", "Discord"),
            Target("gateway.discord.gg", "Discord (gateway)"),
            Target("cdn.discordapp.com", "Discord (CDN)"),
        )
        private const val TIMEOUT_MS = 4000
    }

    fun run(candidates: List<DesyncStrategy>, extraHosts: List<String>, progress: (String) -> Unit): Result {
        val targets = TARGETS + extraHosts.map { Target(it, it) }

        progress("Проверяю доступ в интернет…")
        val online = listOf("www.cloudflare.com", "www.google.com").any { probe(it, Presets.NONE) >= 0 }
        if (!online) throw IllegalStateException("Нет доступа в интернет: контрольные сайты не отвечают")

        val pool = Executors.newFixedThreadPool(minOf(targets.size, 8))
        try {
            val base = measure(pool, targets, Presets.NONE)
            progress("Без обхода: ${base.ok}/${targets.size}")
            val scores = ArrayList<Score>()
            for ((i, st) in candidates.withIndex()) {
                val sc = measure(pool, targets, st)
                scores += sc
                progress("[${i + 1}/${candidates.size}] ${st.title}: ${sc.ok}/${targets.size}" +
                    if (sc.ok > 0) " (~${sc.avgMs} мс)" else "")
                if (sc.ok == targets.size) break
            }
            val best = scores.maxWithOrNull(compareBy<Score>({ it.ok }, { -it.avgMs }))
            return Result(best?.takeIf { it.ok > 0 }?.strategy, scores, base.ok, targets.size)
        } finally {
            pool.shutdownNow()
        }
    }

    private fun measure(pool: ExecutorService, targets: List<Target>, st: DesyncStrategy): Score {
        val futures = targets.map { t -> pool.submit(Callable<Long> { probe(t.host, st) }) }
        var ok = 0
        var sum = 0L
        for (f in futures) {
            val ms = try { f.get(20, TimeUnit.SECONDS) } catch (e: Exception) { -1L }
            if (ms >= 0) { ok++; sum += ms }
        }
        return Score(st, ok, targets.size, if (ok > 0) sum / ok else 0L)
    }

    /** Миллисекунды до ответа сервера или -1. */
    private fun probe(host: String, st: DesyncStrategy): Long {
        for (ip in doh.resolveV4(host).take(2)) {
            val ms = probeIp(host, ip, st)
            if (ms >= 0) return ms
        }
        return -1
    }

    private fun probeIp(host: String, ip: InetAddress, st: DesyncStrategy): Long {
        val s = try { Net.newSocket(protector) } catch (e: Exception) { return -1 }
        return try {
            s.soTimeout = TIMEOUT_MS
            s.connect(InetSocketAddress(ip, 443), TIMEOUT_MS)
            val hello = ClientHelloBuilder.build(host)
            val t0 = System.nanoTime()
            Desync.send(s, hello, st)
            val hdr = ByteArray(5)
            var off = 0
            val input = s.getInputStream()
            while (off < 5) {
                val r = input.read(hdr, off, 5 - off)
                if (r < 0) return -1
                off += r
            }
            // 0x16 — ServerHello, 0x15 — alert: сервер ответил, значит DPI не помешал
            if ((hdr[0].toInt() == 0x16 || hdr[0].toInt() == 0x15) && hdr[1].toInt() == 0x03) (System.nanoTime() - t0) / 1_000_000 else -1
        } catch (e: Exception) {
            -1
        } finally {
            runCatching { s.close() }
        }
    }
}
