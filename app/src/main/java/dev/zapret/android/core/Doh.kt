package dev.zapret.android.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Исключает сокет из VPN, чтобы наш собственный трафик не зациклился в TUN. */
interface Protector {
    fun protect(s: Socket)
    fun protect(s: DatagramSocket)
}

object Net {
    fun newSocket(p: Protector?): Socket {
        val s = Socket()
        s.bind(null) // создаёт дескриптор, без него protect() нечего защищать
        p?.protect(s)
        s.tcpNoDelay = true
        return s
    }

    fun newUdp(p: Protector?): DatagramSocket {
        val s = DatagramSocket()
        p?.protect(s)
        return s
    }
}

object Dns {
    private fun end(q: ByteArray): Int {
        var p = 12
        while (p < q.size) {
            val l = Ip.u8(q, p)
            if (l == 0) { p++; break }
            p += l + 1
        }
        return p
    }

    fun qtype(q: ByteArray): Int {
        val p = end(q)
        return if (p + 4 <= q.size) Ip.u16(q, p) else -1
    }

    fun rcode(r: ByteArray): Int = if (r.size >= 4) r[3].toInt() and 0x0f else -1

    /** Пустой успешный ответ (NODATA) — так отвечаем на AAAA, чтобы весь трафик шёл по IPv4. */
    fun nodata(q: ByteArray): ByteArray {
        val e = minOf(end(q) + 4, q.size)
        val r = q.copyOf(e)
        r[2] = (0x80 or (q[2].toInt() and 0x01)).toByte()
        r[3] = 0x80.toByte()
        Ip.put16(r, 6, 0); Ip.put16(r, 8, 0); Ip.put16(r, 10, 0)
        return r
    }

    fun queryA(host: String): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(byteArrayOf(0x5a, 0x11, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in host.trim('.').split('.')) {
            val b = label.toByteArray(Charsets.ISO_8859_1)
            o.write(b.size); o.write(b)
        }
        o.write(0); o.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))
        return o.toByteArray()
    }

    private fun skipName(b: ByteArray, start: Int): Int {
        var p = start
        while (p < b.size) {
            val l = Ip.u8(b, p)
            if (l == 0) return p + 1
            if ((l and 0xC0) == 0xC0) return p + 2
            p += l + 1
        }
        return b.size
    }

    fun parseA(r: ByteArray): List<InetAddress> {
        val res = ArrayList<InetAddress>()
        try {
            val qd = Ip.u16(r, 4)
            val an = Ip.u16(r, 6)
            var p = 12
            repeat(qd) { p = skipName(r, p) + 4 }
            repeat(an) {
                p = skipName(r, p)
                val type = Ip.u16(r, p)
                val rdlen = Ip.u16(r, p + 8)
                if (type == 1 && rdlen == 4) res += InetAddress.getByAddress(r.copyOfRange(p + 10, p + 14))
                p += 10 + rdlen
            }
        } catch (e: IndexOutOfBoundsException) {
        }
        return res
    }
}

/** DNS-over-HTTPS клиент (RFC 8484) с кэшем и откатом на обычный UDP-DNS. Провайдерский DNS часто подменяет ответы. */
class Doh(private val protector: Protector?) {
    private class Server(val host: String, val ip: String)
    private class Conn(val ssl: SSLSocket, val server: Server) {
        val input = BufferedInputStream(ssl.inputStream)
        val output = ssl.outputStream
        fun close() { runCatching { ssl.close() } }
    }
    private class Cached(val data: ByteArray, val expires: Long)

    private val servers = listOf(
        Server("dns.google", "8.8.8.8"),
        Server("cloudflare-dns.com", "1.1.1.1"),
        Server("dns.google", "8.8.4.4"),
    )
    private val idle = ConcurrentLinkedQueue<Conn>()
    private val cache = ConcurrentHashMap<String, Cached>()

    fun query(q: ByteArray): ByteArray? {
        if (q.size < 12) return null
        val key = String(q, 2, q.size - 2, Charsets.ISO_8859_1)
        val hit = cache[key]
        if (hit != null) {
            if (hit.expires > System.currentTimeMillis()) return withId(hit.data, q)
            cache.remove(key)
        }
        val r = viaDoh(q) ?: viaUdp(q) ?: return null
        if (cache.size < 1000) cache[key] = Cached(r, System.currentTimeMillis() + 60_000)
        return r
    }

    fun resolveV4(host: String): List<InetAddress> {
        query(Dns.queryA(host))?.let { r -> Dns.parseA(r).takeIf { it.isNotEmpty() }?.let { return it } }
        return try {
            InetAddress.getAllByName(host).filter { it.address.size == 4 }
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun withId(data: ByteArray, q: ByteArray): ByteArray {
        val r = data.copyOf()
        r[0] = q[0]; r[1] = q[1]
        return r
    }

    private fun viaDoh(q: ByteArray): ByteArray? {
        repeat(2) {
            val c = idle.poll() ?: connect() ?: return null
            try {
                val r = exchange(c, q)
                idle.add(c)
                return r
            } catch (e: Exception) {
                c.close()
            }
        }
        return null
    }

    private fun connect(): Conn? {
        for (srv in servers) {
            var raw: Socket? = null
            try {
                raw = Net.newSocket(protector)
                raw.connect(InetSocketAddress(srv.ip, 443), 4000)
                raw.soTimeout = 5000
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, srv.host, 443, true) as SSLSocket
                val params: SSLParameters = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS" // проверка имени в сертификате
                ssl.sslParameters = params
                ssl.startHandshake()
                return Conn(ssl, srv)
            } catch (e: Exception) {
                runCatching { raw?.close() }
            }
        }
        return null
    }

    private fun readLine(i: BufferedInputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val c = i.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString()
            if (c == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(c.toChar())
        }
    }

    private fun readN(i: BufferedInputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = i.read(b, off, n - off)
            if (r < 0) throw IOException("EOF")
            off += r
        }
        return b
    }

    private fun exchange(c: Conn, q: ByteArray): ByteArray {
        val head = "POST /dns-query HTTP/1.1\r\nHost: ${c.server.host}\r\n" +
            "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n" +
            "Content-Length: ${q.size}\r\n\r\n"
        c.output.write(head.toByteArray(Charsets.ISO_8859_1))
        c.output.write(q)
        c.output.flush()

        val status = readLine(c.input) ?: throw IOException("EOF")
        if (!status.contains(" 200")) throw IOException(status)
        var len = -1
        var chunked = false
        while (true) {
            val l = readLine(c.input) ?: throw IOException("EOF")
            if (l.isEmpty()) break
            val lc = l.lowercase()
            if (lc.startsWith("content-length:")) len = lc.substringAfter(':').trim().toInt()
            if (lc.startsWith("transfer-encoding:") && lc.contains("chunked")) chunked = true
        }
        if (!chunked) {
            if (len < 0) throw IOException("нет Content-Length")
            return readN(c.input, len)
        }
        val body = ByteArrayOutputStream()
        while (true) {
            val size = (readLine(c.input) ?: throw IOException("EOF")).substringBefore(';').trim().toInt(16)
            if (size == 0) { readLine(c.input); break }
            body.write(readN(c.input, size))
            readLine(c.input)
        }
        return body.toByteArray()
    }

    private fun viaUdp(q: ByteArray): ByteArray? {
        var s: DatagramSocket? = null
        return try {
            s = Net.newUdp(protector)
            s.soTimeout = 3000
            s.connect(InetAddress.getByName("8.8.8.8"), 53)
            s.send(DatagramPacket(q, q.size))
            val buf = ByteArray(1500)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            buf.copyOf(p.length)
        } catch (e: Exception) {
            null
        } finally {
            s?.close()
        }
    }
}
