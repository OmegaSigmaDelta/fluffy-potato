package dev.zapret.android.core

import java.util.concurrent.atomic.AtomicInteger

/** Разбор и сборка IPv4-пакетов (TCP / UDP / ICMP) для обмена с TUN-интерфейсом. */
object Ip {
    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    private val ipId = AtomicInteger(1)

    fun u8(b: ByteArray, i: Int): Int = b[i].toInt() and 0xff
    fun u16(b: ByteArray, i: Int): Int = (u8(b, i) shl 8) or u8(b, i + 1)
    fun u32(b: ByteArray, i: Int): Long = (u16(b, i).toLong() shl 16) or u16(b, i + 2).toLong()
    fun int32(b: ByteArray, i: Int): Int = u32(b, i).toInt()

    fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte()
    }

    fun put32(b: ByteArray, i: Int, v: Long) {
        put16(b, i, ((v ushr 16) and 0xffff).toInt()); put16(b, i + 2, (v and 0xffff).toInt())
    }

    fun bytes(ip: Int): ByteArray =
        byteArrayOf((ip ushr 24).toByte(), (ip ushr 16).toByte(), (ip ushr 8).toByte(), ip.toByte())

    fun checksum(b: ByteArray, off: Int, len: Int, seed: Long = 0): Int {
        var sum = seed
        var i = off
        val end = off + len
        while (i + 1 < end) { sum += u16(b, i); i += 2 }
        if (i < end) sum += (u8(b, i) shl 8).toLong()
        while ((sum ushr 16) != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.toInt().inv() and 0xffff
    }

    private fun pseudo(src: Int, dst: Int, proto: Int, len: Int): Long =
        ((src ushr 16) + (src and 0xffff) + (dst ushr 16) + (dst and 0xffff) + proto + len).toLong()

    private fun ipHeader(p: ByteArray, total: Int, proto: Int, src: Int, dst: Int) {
        p[0] = 0x45
        put16(p, 2, total)
        put16(p, 4, ipId.getAndIncrement() and 0xffff)
        put16(p, 6, 0x4000)
        p[8] = 64
        p[9] = proto.toByte()
        put32(p, 12, src.toLong() and 0xffffffffL)
        put32(p, 16, dst.toLong() and 0xffffffffL)
        put16(p, 10, checksum(p, 0, 20))
    }

    fun tcp(
        src: Int, dst: Int, sport: Int, dport: Int, seq: Long, ack: Long, flags: Int, win: Int,
        data: ByteArray?, doff: Int, dlen: Int, mss: Int = 0,
    ): ByteArray {
        val opt = if (mss > 0) 4 else 0
        val thl = 20 + opt
        val total = 20 + thl + dlen
        val p = ByteArray(total)
        ipHeader(p, total, PROTO_TCP, src, dst)
        val t = 20
        put16(p, t, sport); put16(p, t + 2, dport)
        put32(p, t + 4, seq and 0xffffffffL); put32(p, t + 8, ack and 0xffffffffL)
        p[t + 12] = ((thl / 4) shl 4).toByte()
        p[t + 13] = flags.toByte()
        put16(p, t + 14, win)
        if (opt > 0) { p[t + 20] = 2; p[t + 21] = 4; put16(p, t + 22, mss) }
        if (dlen > 0 && data != null) System.arraycopy(data, doff, p, t + thl, dlen)
        put16(p, t + 16, checksum(p, t, thl + dlen, pseudo(src, dst, PROTO_TCP, thl + dlen)))
        return p
    }

    fun udp(src: Int, dst: Int, sport: Int, dport: Int, data: ByteArray, doff: Int, dlen: Int): ByteArray {
        val total = 28 + dlen
        val p = ByteArray(total)
        ipHeader(p, total, PROTO_UDP, src, dst)
        put16(p, 20, sport); put16(p, 22, dport); put16(p, 24, 8 + dlen)
        System.arraycopy(data, doff, p, 28, dlen)
        var c = checksum(p, 20, 8 + dlen, pseudo(src, dst, PROTO_UDP, 8 + dlen))
        if (c == 0) c = 0xffff
        put16(p, 26, c)
        return p
    }

    /** ICMP «порт недоступен» в ответ на исходный пакет (так приложение сразу переходит с QUIC на TCP). */
    fun icmpPortUnreachable(origDst: Int, origSrc: Int, orig: ByteArray, origLen: Int): ByteArray {
        val ihl = (orig[0].toInt() and 0xf) * 4
        val q = minOf(origLen, ihl + 8)
        val total = 20 + 8 + q
        val p = ByteArray(total)
        ipHeader(p, total, PROTO_ICMP, origDst, origSrc)
        p[20] = 3; p[21] = 3
        System.arraycopy(orig, 0, p, 28, q)
        put16(p, 22, checksum(p, 20, 8 + q))
        return p
    }

    /** (MSS, window scale) из опций SYN; нули, если опций нет. */
    fun synOptions(b: ByteArray, ihl: Int, thl: Int): Pair<Int, Int> {
        var mss = 0
        var ws = 0
        var i = ihl + 20
        val end = ihl + thl
        while (i < end) {
            val kind = u8(b, i)
            if (kind == 0) break
            if (kind == 1) { i++; continue }
            if (i + 1 >= end) break
            val l = u8(b, i + 1)
            if (l < 2) break
            if (kind == 2 && l == 4 && i + 3 < end) mss = u16(b, i + 2)
            if (kind == 3 && l == 3 && i + 2 < end) ws = minOf(u8(b, i + 2), 14)
            i += l
        }
        return mss to ws
    }
}
