package dev.zapret.android.core

import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/** Разбор TLS ClientHello и сборка тестового ClientHello для автоподбора. */
object Tls {
    class Hello(val sni: String?, val sniOffset: Int, val sniLen: Int)

    fun isTlsHandshake(d: ByteArray, len: Int = d.size): Boolean =
        len >= 6 && d[0].toInt() == 0x16 && d[1].toInt() == 0x03

    fun isClientHello(d: ByteArray, len: Int = d.size): Boolean =
        isTlsHandshake(d, len) && d[5].toInt() == 0x01

    /** Полный размер первой TLS-записи (с заголовком). */
    fun recordSize(d: ByteArray): Int = 5 + Ip.u16(d, 3)

    fun parse(d: ByteArray, len: Int = d.size): Hello? {
        if (!isClientHello(d, len)) return null
        return try {
            var p = 5 + 4 + 2 + 32
            p += 1 + Ip.u8(d, p)                 // session id
            p += 2 + Ip.u16(d, p)                // cipher suites
            p += 1 + Ip.u8(d, p)                 // compression
            val extEnd = minOf(len, p + 2 + Ip.u16(d, p))
            p += 2
            while (p + 4 <= extEnd) {
                val type = Ip.u16(d, p)
                val l = Ip.u16(d, p + 2)
                if (type == 0) {
                    val nameLen = Ip.u16(d, p + 7)
                    val nameOff = p + 9
                    if (nameOff + nameLen > len) return Hello(null, -1, 0)
                    return Hello(String(d, nameOff, nameLen, Charsets.ISO_8859_1).lowercase(), nameOff, nameLen)
                }
                p += 4 + l
            }
            Hello(null, -1, 0)
        } catch (e: IndexOutOfBoundsException) {
            null
        }
    }

    /** Режет первую запись на две TLS-записи в позиции c (индекс в исходном буфере, 6 ≤ c < конец записи). */
    fun splitRecord(d: ByteArray, c: Int): ByteArray {
        val bodyLen = Ip.u16(d, 3)
        val k = c - 5
        val out = ByteArray(d.size + 5)
        System.arraycopy(d, 0, out, 0, c)
        Ip.put16(out, 3, k)
        System.arraycopy(d, 0, out, c, 3)
        Ip.put16(out, c + 3, bodyLen - k)
        System.arraycopy(d, c, out, c + 5, d.size - c)
        return out
    }
}

/** Разбор HTTP-запроса: нужен смещение и длина значения заголовка Host. */
object Http {
    private val METHODS = listOf("GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "CONNECT ")

    fun isRequest(d: ByteArray, len: Int = d.size): Boolean {
        if (len < 8) return false
        val head = String(d, 0, minOf(len, 8), Charsets.ISO_8859_1)
        return METHODS.any { head.startsWith(it) }
    }

    /** Возвращает (offset, length) значения Host или null. */
    fun hostRange(d: ByteArray, len: Int = d.size): Pair<Int, Int>? {
        if (!isRequest(d, len)) return null
        val s = String(d, 0, len, Charsets.ISO_8859_1)
        val m = Regex("\\r\\nhost:[ \\t]*([^\\r\\n]+)", RegexOption.IGNORE_CASE).find(s) ?: return null
        val g = m.groups[1] ?: return null
        return g.range.first to (g.range.last - g.range.first + 1)
    }

    fun host(d: ByteArray, len: Int = d.size): String? =
        hostRange(d, len)?.let { String(d, it.first, it.second, Charsets.ISO_8859_1).substringBefore(':').trim().lowercase() }
}

/** Правдоподобный TLS 1.3 ClientHello для проверки стратегий: сервер отвечает ServerHello, а DPI блокирует по SNI. */
object ClientHelloBuilder {
    private val rnd = SecureRandom()

    fun build(sni: String): ByteArray {
        val host = sni.toByteArray(Charsets.ISO_8859_1)
        val ext = ByteArrayOutputStream()
        fun u16(o: ByteArrayOutputStream, v: Int) { o.write(v shr 8); o.write(v and 0xff) }
        fun extension(type: Int, body: ByteArray) { u16(ext, type); u16(ext, body.size); ext.write(body) }
        fun bytes(vararg v: Int) = ByteArray(v.size) { v[it].toByte() }

        // server_name
        val sn = ByteArrayOutputStream()
        u16(sn, host.size + 3); sn.write(0); u16(sn, host.size); sn.write(host)
        extension(0x0000, sn.toByteArray())
        extension(0x000a, bytes(0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18))             // supported_groups
        extension(0x000b, bytes(0x01, 0x00))                                                 // ec_point_formats
        extension(0x000d, bytes(0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03)) // signature_algorithms
        extension(0x0010, bytes(0x00, 0x09, 0x08, 'h'.code, 't'.code, 't'.code, 'p'.code, '/'.code, '1'.code, '.'.code, '1'.code)) // ALPN
        extension(0x002b, bytes(0x02, 0x03, 0x04))                                           // supported_versions: TLS 1.3
        val ks = ByteArray(32).also { rnd.nextBytes(it) }
        val keyShare = ByteArrayOutputStream()
        u16(keyShare, 36); u16(keyShare, 0x001d); u16(keyShare, 32); keyShare.write(ks)
        extension(0x0033, keyShare.toByteArray())
        extension(0x002d, bytes(0x01, 0x01))                                                 // psk_key_exchange_modes

        val body = ByteArrayOutputStream()
        body.write(0x03); body.write(0x03)
        body.write(ByteArray(32).also { rnd.nextBytes(it) })
        body.write(32); body.write(ByteArray(32).also { rnd.nextBytes(it) })
        val suites = intArrayOf(0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8)
        u16(body, suites.size * 2); suites.forEach { u16(body, it) }
        body.write(1); body.write(0)
        u16(body, ext.size()); body.write(ext.toByteArray())

        val hs = ByteArrayOutputStream()
        hs.write(0x01); hs.write(body.size() shr 16); hs.write((body.size() shr 8) and 0xff); hs.write(body.size() and 0xff)
        hs.write(body.toByteArray())

        val rec = ByteArrayOutputStream()
        rec.write(0x16); rec.write(0x03); rec.write(0x01)
        u16(rec, hs.size()); rec.write(hs.toByteArray())
        return rec.toByteArray()
    }
}
