package dev.zapret.android.core

import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Замена связке iptables + nfqws, которой нужен root.
 *
 * Весь IPv4-трафик устройства приходит в TUN. Движок сам терминирует TCP (минимальный пользовательский стек),
 * открывает «защищённое» соединение с настоящим сервером и пересылает данные. Первый пакет соединения
 * (TLS ClientHello / HTTP-запрос) отправляется через [Desync.send] с выбранной стратегией.
 * UDP пересылается как есть; QUIC (UDP/443) отклоняется ICMP-ответом, чтобы приложения сразу ушли на TCP;
 * DNS-запросы обслуживает [Doh].
 */
class TunEngine(
    private val tunIn: FileInputStream,
    private val tunOut: FileOutputStream,
    private val protector: Protector,
    private val policy: HostPolicy,
    private val strategy: DesyncStrategy,
    private val doh: Doh,
    private val gameFilter: Boolean,
    private val blockQuic: Boolean = true,
    private val blockIpv6: Boolean = true,
) {
    companion object {
        private const val M32 = 0xFFFFFFFFL
        private const val MAX_PENDING = 512 * 1024
        private const val IDLE_MS = 10 * 60_000L
        private val FIN_MARK = ByteArray(0)

        /** Знак разности порядковых номеров с учётом переполнения 32 бит. */
        private fun sdiff(a: Long, b: Long): Long = ((a - b) shl 32) shr 32
    }

    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "zapret-io").apply { isDaemon = true } }
    private val tcp = ConcurrentHashMap<Long, TcpSession>()
    private val udp = ConcurrentHashMap<Long, UdpFlow>()
    private val writeLock = Any()
    @Volatile private var running = true

    private val statTcp = AtomicInteger()
    private val statDesync = AtomicInteger()

    // ---------------------------------------------------------------- основной цикл

    fun run() {
        pool.execute {
            var tick = 0
            try {
                while (running) {
                    Thread.sleep(500)
                    val now = System.currentTimeMillis()
                    for (s in tcp.values) s.timer(now)
                    if (++tick % 60 == 0) {
                        for (f in udp.values) if (now - f.last > 60_000) f.close()
                    }
                }
            } catch (e: InterruptedException) {
            }
        }
        val buf = ByteArray(65536)
        try {
            while (running) {
                val n = tunIn.read(buf)
                if (n < 0) break
                if (n > 0) handle(buf, n)
            }
        } catch (e: Exception) {
            if (running) LogBus.log("TUN закрыт: ${e.message}")
        } finally {
            stop()
        }
    }

    fun stop() {
        if (!running) return
        running = false
        LogBus.log("Соединений: ${statTcp.get()}, с обходом: ${statDesync.get()}")
        for (s in tcp.values) s.abort(false)
        for (f in udp.values) f.close()
        pool.shutdownNow()
    }

    private fun emit(pkt: ByteArray) {
        try {
            synchronized(writeLock) { tunOut.write(pkt) }
        } catch (e: IOException) {
            // TUN уже закрыт — сервис останавливается
        }
    }

    private fun handle(b: ByteArray, n: Int) {
        if (n < 20 || (b[0].toInt() shr 4) != 4) return
        val ihl = (b[0].toInt() and 0xf) * 4
        val total = minOf(Ip.u16(b, 2), n)
        if (ihl < 20 || total < ihl) return
        if ((Ip.u16(b, 6) and 0x3fff) != 0) return          // фрагменты не поддерживаем
        if (Ip.u8(b, 16) >= 224) return                     // multicast / broadcast
        val src = Ip.int32(b, 12)
        val dst = Ip.int32(b, 16)
        when (Ip.u8(b, 9)) {
            Ip.PROTO_TCP -> onTcp(b, ihl, total, src, dst)
            Ip.PROTO_UDP -> onUdp(b, ihl, total, src, dst)
        }
    }

    private fun key(sport: Int, dport: Int, dst: Int): Long =
        (sport.toLong() shl 48) or (dport.toLong() shl 32) or (dst.toLong() and M32)

    // ---------------------------------------------------------------- TCP

    private fun onTcp(b: ByteArray, ihl: Int, total: Int, src: Int, dst: Int) {
        if (total - ihl < 20) return
        val sport = Ip.u16(b, ihl)
        val dport = Ip.u16(b, ihl + 2)
        val seq = Ip.u32(b, ihl + 4)
        val ack = Ip.u32(b, ihl + 8)
        val thl = (Ip.u8(b, ihl + 12) shr 4) * 4
        val flags = Ip.u8(b, ihl + 13)
        val win = Ip.u16(b, ihl + 14)
        val poff = ihl + thl
        val plen = total - poff
        if (thl < 20 || plen < 0) return

        val k = key(sport, dport, dst)
        val s = tcp[k]
        if ((flags and Ip.SYN) != 0 && (flags and Ip.ACK) == 0) {
            if (s != null) return // повтор SYN, пока идёт подключение
            val (mss, ws) = Ip.synOptions(b, ihl, thl)
            val ns = TcpSession(src, sport, dst, dport, k)
            tcp[k] = ns
            statTcp.incrementAndGet()
            ns.start(seq, mss, ws, win)
            return
        }
        if (s == null) {
            if ((flags and Ip.RST) == 0) {
                val rstSeq = if ((flags and Ip.ACK) != 0) ack else 0L
                val rstAck = (seq + plen + (if ((flags and (Ip.SYN or Ip.FIN)) != 0) 1 else 0)) and M32
                val fl = Ip.RST or (if ((flags and Ip.ACK) != 0) 0 else Ip.ACK)
                emit(Ip.tcp(dst, src, dport, sport, rstSeq, rstAck, fl, 0, null, 0, 0))
            }
            return
        }
        s.onSegment(seq, ack, flags, win, b, poff, plen)
    }

    private class Seg(val seq: Long, val data: ByteArray) {
        var sentAt = System.currentTimeMillis()
        var tries = 0
    }

    private inner class TcpSession(
        private val cip: Int, private val cport: Int,
        private val sip: Int, private val sport: Int,
        private val key: Long,
    ) {
        private val lock = ReentrantLock()
        private val cond = lock.newCondition()
        @Volatile private var closed = false
        @Volatile private var lastActive = System.currentTimeMillis()
        private var sock: Socket? = null

        private var clientNext = 0L      // следующий ожидаемый байт от клиента
        private var serverSeq = 0L       // следующий номер, который отправим клиенту
        private var sndUna = 0L          // первый неподтверждённый клиентом номер
        private var clientWin = 65535
        private var wscale = 0
        private var mss = 536
        private var dupAcks = 0
        private var clientFin = false
        private var serverFinSent = false
        private var finAcked = false

        private val queue = LinkedBlockingQueue<ByteArray>()
        private val pending = AtomicInteger(0)
        private val unacked = java.util.ArrayDeque<Seg>()

        fun start(isn: Long, mssOpt: Int, ws: Int, win: Int) {
            clientNext = (isn + 1) and M32
            mss = if (mssOpt > 0) minOf(mssOpt, 1400) else 536
            // В SYN-ACK мы не отправляем window scale, значит масштабирование отключено в обе стороны.
            wscale = 0
            clientWin = win
            pool.execute { connectAndRun() }
        }

        private fun emitLocked(flags: Int, data: ByteArray?, len: Int, seq: Long = serverSeq, mssOpt: Int = 0) {
            emit(Ip.tcp(sip, cip, sport, cport, seq, clientNext, flags, 65535, data, 0, len, mssOpt))
        }

        private fun connectAndRun() {
            val s = try {
                Net.newSocket(protector)
            } catch (e: Exception) {
                refuse(); return
            }
            try {
                s.connect(InetSocketAddress(InetAddress.getByAddress(Ip.bytes(sip)), sport), 10_000)
            } catch (e: Exception) {
                runCatching { s.close() }
                refuse(); return
            }
            if (closed) { runCatching { s.close() }; return }
            sock = s
            lock.withLock {
                val isn = Random.nextLong() and M32
                sndUna = isn
                serverSeq = isn
                emitLocked(Ip.SYN or Ip.ACK, null, 0, isn, 1400)
                serverSeq = (isn + 1) and M32
            }
            lastActive = System.currentTimeMillis()
            pool.execute { writerLoop(s) }
            readerLoop(s)
        }

        private fun refuse() {
            closed = true
            lock.withLock { emitLocked(Ip.RST or Ip.ACK, null, 0, 0L) }
            tcp.remove(key, this)
        }

        // ---- пакеты от клиента (поток TUN)

        fun onSegment(seq: Long, ack: Long, flags: Int, win: Int, b: ByteArray, off: Int, len: Int) {
            lastActive = System.currentTimeMillis()
            if ((flags and Ip.RST) != 0) { abort(false); return }
            lock.withLock {
                if ((flags and Ip.ACK) != 0) {
                    val d = sdiff(ack, sndUna)
                    if (d > 0 && sdiff(ack, serverSeq) <= 0) {
                        sndUna = ack
                        dupAcks = 0
                        while (true) {
                            val f = unacked.peekFirst() ?: break
                            if (sdiff((f.seq + f.data.size) and M32, sndUna) <= 0) unacked.pollFirst() else break
                        }
                        if (serverFinSent && sdiff(ack, serverSeq) == 0L) finAcked = true
                    } else if (d == 0L && len == 0 && (flags and (Ip.SYN or Ip.FIN)) == 0 && unacked.isNotEmpty()) {
                        if (++dupAcks == 3) retransmitFirst()
                    }
                    clientWin = win shl wscale
                    cond.signalAll()
                }
                if (len > 0) acceptData(seq, b, off, len)
                if ((flags and Ip.FIN) != 0 && !clientFin) {
                    val endSeq = (seq + len) and M32
                    if (sdiff(endSeq, clientNext) == 0L) {
                        clientFin = true
                        clientNext = (clientNext + 1) and M32
                        queue.add(FIN_MARK)
                        emitLocked(Ip.ACK, null, 0)
                    }
                }
                if (clientFin && serverFinSent && finAcked) finish()
            }
        }

        private fun acceptData(seq: Long, b: ByteArray, off: Int, len: Int) {
            var s0 = seq
            var o = off
            var l = len
            val d = sdiff(s0, clientNext)
            if (d < 0) {                                   // повторная передача: берём только новую часть
                val skip = -d
                if (skip >= l) { emitLocked(Ip.ACK, null, 0); return }
                s0 = (s0 + skip) and M32
                o += skip.toInt()
                l -= skip.toInt()
            }
            if (sdiff(s0, clientNext) != 0L) {             // дыра — просим повторить
                emitLocked(Ip.ACK, null, 0); return
            }
            if (pending.get() > MAX_PENDING) return        // очередь переполнена: клиент повторит позже
            clientNext = (clientNext + l) and M32
            queue.add(b.copyOfRange(o, o + l))
            pending.addAndGet(l)
            emitLocked(Ip.ACK, null, 0)
        }

        // ---- клиент -> сервер

        private fun writerLoop(s: Socket) {
            try {
                val out = s.getOutputStream()
                var first = true
                var finAfter = false
                while (true) {
                    var chunk = queue.take()
                    if (chunk === FIN_MARK) break
                    pending.addAndGet(-chunk.size)
                    if (first) {
                        first = false
                        // ClientHello может прийти в нескольких сегментах — собираем целиком
                        if (Tls.isTlsHandshake(chunk)) {
                            val need = Tls.recordSize(chunk)
                            if (chunk.size < need && need <= 20000) {
                                val acc = java.io.ByteArrayOutputStream()
                                acc.write(chunk)
                                while (acc.size() < need) {
                                    val next = queue.poll(300, TimeUnit.MILLISECONDS) ?: break
                                    if (next === FIN_MARK) { finAfter = true; break }
                                    pending.addAndGet(-next.size)
                                    acc.write(next)
                                }
                                chunk = acc.toByteArray()
                            }
                        }
                        sendFirst(s, chunk)
                        if (finAfter) break
                    } else {
                        out.write(chunk)
                    }
                    lastActive = System.currentTimeMillis()
                }
                runCatching { s.shutdownOutput() }
            } catch (e: Exception) {
                if (!closed) abort(true)
            }
        }

        private fun sendFirst(s: Socket, chunk: ByteArray) {
            val looksTls = Tls.isClientHello(chunk)
            val looksHttp = !looksTls && Http.isRequest(chunk)
            val portOk = sport == 443 || sport == 80 || (gameFilter && sport >= 1024)
            if (portOk && (looksTls || looksHttp)) {
                val host = if (looksTls) Tls.parse(chunk)?.sni else Http.host(chunk)
                if (policy.shouldDesync(host, sip)) {
                    statDesync.incrementAndGet()
                    Desync.send(s, chunk, strategy)
                    return
                }
            }
            s.getOutputStream().write(chunk)
        }

        // ---- сервер -> клиент

        private fun readerLoop(s: Socket) {
            try {
                val input = s.getInputStream()
                val buf = ByteArray(mss)
                while (!closed) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    lastActive = System.currentTimeMillis()
                    sendData(buf.copyOf(n))
                }
                lock.withLock {
                    if (!closed && !serverFinSent) {
                        emitLocked(Ip.FIN or Ip.ACK, null, 0)
                        serverSeq = (serverSeq + 1) and M32
                        serverFinSent = true
                        if (clientFin && sdiff(sndUna, serverSeq) == 0L) finAcked = true
                        if (clientFin && finAcked) finish()
                    }
                }
            } catch (e: Exception) {
                if (!closed) abort(true)
            }
        }

        private fun sendData(data: ByteArray) {
            lock.withLock {
                while (!closed) {
                    val inflight = sdiff(serverSeq, sndUna)
                    if (inflight == 0L || inflight + data.size <= clientWin) break
                    cond.await(200, TimeUnit.MILLISECONDS)
                }
                if (closed) return
                unacked.addLast(Seg(serverSeq, data))
                emitLocked(Ip.ACK or Ip.PSH, data, data.size)
                serverSeq = (serverSeq + data.size) and M32
            }
        }

        private fun retransmitFirst() {
            val f = unacked.peekFirst() ?: return
            f.sentAt = System.currentTimeMillis()
            f.tries++
            emit(Ip.tcp(sip, cip, sport, cport, f.seq, clientNext, Ip.ACK or Ip.PSH, 65535, f.data, 0, f.data.size))
        }

        /** Раз в полсекунды: повторная отправка потерянного и очистка простаивающих соединений. */
        fun timer(now: Long) {
            if (closed) return
            if (now - lastActive > IDLE_MS) { abort(true); return }
            lock.withLock {
                val f = unacked.peekFirst() ?: return
                if (now - f.sentAt > 1000) {
                    if (f.tries >= 8) { abort(true); return }
                    retransmitFirst()
                }
            }
        }

        // ---- завершение

        private fun finish() {
            closed = true
            runCatching { sock?.close() }
            queue.clear()
            tcp.remove(key, this)
            cond.signalAll()
        }

        fun abort(sendRst: Boolean) {
            if (closed) return
            closed = true
            if (sendRst) lock.withLock { emitLocked(Ip.RST or Ip.ACK, null, 0) }
            runCatching { sock?.close() }
            tcp.remove(key, this)
            lock.withLock { cond.signalAll() }
        }
    }

    // ---------------------------------------------------------------- UDP

    private fun looksLikeStunOrDiscord(d: ByteArray, off: Int, len: Int): Boolean {
        if (len >= 20 && Ip.u32(d, off + 4) == 0x2112A442L) return true            // STUN
        return len == 74 && Ip.u16(d, off) == 0x0001 && Ip.u16(d, off + 2) == 0x0046 // Discord IP discovery
    }

    private fun onUdp(b: ByteArray, ihl: Int, total: Int, src: Int, dst: Int) {
        if (total - ihl < 8) return
        val sport = Ip.u16(b, ihl)
        val dport = Ip.u16(b, ihl + 2)
        val poff = ihl + 8
        val plen = minOf(Ip.u16(b, ihl + 4) - 8, total - poff)
        if (plen < 0) return

        if (dport == 53) {
            val q = b.copyOfRange(poff, poff + plen)
            pool.execute {
                val r = if (blockIpv6 && Dns.qtype(q) == 28) Dns.nodata(q) else doh.query(q)
                if (r != null) emit(Ip.udp(dst, src, 53, sport, r, 0, r.size))
            }
            return
        }
        if (dport == 443 && blockQuic) {
            emit(Ip.icmpPortUnreachable(dst, src, b, total))
            return
        }
        val k = key(sport, dport, dst)
        var f = udp[k]
        if (f == null) {
            f = try {
                UdpFlow(src, sport, dst, dport, k)
            } catch (e: Exception) {
                return
            }
            udp[k] = f
            if (strategy.udpFake && looksLikeStunOrDiscord(b, poff, plen)) f.sendFakes()
        }
        f.send(b, poff, plen)
    }

    private inner class UdpFlow(
        private val cip: Int, private val cport: Int,
        private val sip: Int, private val sport: Int,
        private val key: Long,
    ) {
        private val ds = Net.newUdp(protector)
        @Volatile var last = System.currentTimeMillis()
        @Volatile private var closed = false

        init {
            try {
                ds.connect(InetAddress.getByAddress(Ip.bytes(sip)), sport)
            } catch (e: Exception) {
                ds.close(); throw e
            }
            pool.execute { readLoop() }
        }

        fun sendFakes() {
            val fake = ByteArray(64)
            repeat(6) { runCatching { ds.send(DatagramPacket(fake, fake.size)) } }
        }

        fun send(b: ByteArray, off: Int, len: Int) {
            last = System.currentTimeMillis()
            runCatching { ds.send(DatagramPacket(b, off, len)) }
        }

        private fun readLoop() {
            val buf = ByteArray(2048)
            while (!closed) {
                try {
                    val p = DatagramPacket(buf, buf.size)
                    ds.receive(p)
                    last = System.currentTimeMillis()
                    emit(Ip.udp(sip, cip, sport, cport, buf, 0, p.length))
                } catch (e: java.net.PortUnreachableException) {
                    // сервер сообщил, что порт закрыт — продолжаем ждать
                } catch (e: Exception) {
                    break
                }
            }
            close()
        }

        fun close() {
            if (closed) return
            closed = true
            runCatching { ds.close() }
            udp.remove(key, this)
        }
    }
}
