package dev.zapret.android.core

import android.os.ParcelFileDescriptor
import android.system.Os
import java.net.Socket

/** Низкоуровневые опции сокета, недоступные через java.net. */
object SockOpts {
    private const val IPPROTO_IP = 0
    private const val IP_TTL = 2

    fun setTtl(sock: Socket, ttl: Int) {
        // fromSocket делает dup дескриптора: настройки общие с оригиналом, закрываем только копию.
        val pfd = ParcelFileDescriptor.fromSocket(sock)
        try {
            Os.setsockoptInt(pfd.fileDescriptor, IPPROTO_IP, IP_TTL, ttl)
        } finally {
            pfd.close()
        }
    }
}

/**
 * Отправка первого пакета соединения (ClientHello / HTTP-запрос) с обходом DPI — только обычными сокетами.
 */
object Desync {
    private const val DEFAULT_TTL = 64

    private class Target(val off: Int, val len: Int)

    private fun findTarget(d: ByteArray): Target? {
        Tls.parse(d)?.let { return if (it.sniLen > 0) Target(it.sniOffset, it.sniLen) else null }
        return Http.hostRange(d)?.let { Target(it.first, it.second) }
    }

    private fun resolve(c: Cut, t: Target?): Int {
        if (c.anchor == Anchor.START) return c.offset
        if (t == null) return 2
        val base = when (c.anchor) {
            Anchor.SNI -> t.off
            Anchor.SNI_MID -> t.off + t.len / 2
            else -> t.off + t.len
        }
        return base + c.offset
    }

    fun send(sock: Socket, data: ByteArray, st: DesyncStrategy) {
        val out = sock.getOutputStream()
        if (st.isNone || data.size < 2) {
            out.write(data); out.flush(); return
        }
        sock.tcpNoDelay = true
        val target = findTarget(data)

        var payload = data
        var cuts = st.cuts.map { resolve(it, target) }

        val rec = st.tlsRecord
        if (rec != null && Tls.isClientHello(data)) {
            val c = resolve(rec, target)
            val bodyLen = Ip.u16(data, 3)
            if (c in 6..(4 + bodyLen) && 5 + bodyLen <= data.size) {
                payload = Tls.splitRecord(data, c)
                cuts = cuts.map { if (it > c) it + 5 else it }
            }
        }
        cuts = cuts.filter { it in 1 until payload.size }.distinct().sorted()

        val bounds = cuts + payload.size
        var prev = 0
        for ((i, end) in bounds.withIndex()) {
            val first = i == 0
            if (first && st.disorder && cuts.isNotEmpty()) {
                // Сегмент с TTL=1 не дойдёт до сервера; ядро повторит его позже уже с нормальным TTL.
                SockOpts.setTtl(sock, 1)
                try {
                    out.write(payload, prev, end - prev); out.flush()
                    Thread.sleep(2)
                } finally {
                    SockOpts.setTtl(sock, DEFAULT_TTL)
                }
            } else {
                out.write(payload, prev, end - prev); out.flush()
            }
            if (first && st.oob && cuts.isNotEmpty()) sock.sendUrgentData('a'.code)
            if (i < bounds.size - 1) Thread.sleep(st.delayMs)
            prev = end
        }
    }
}
