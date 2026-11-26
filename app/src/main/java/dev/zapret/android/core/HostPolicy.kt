package dev.zapret.android.core

import java.io.File

/** Решает, нужно ли применять обход к соединению: по домену (SNI / Host) и по IP-адресу. */
class HostPolicy(
    private val domains: Set<String>,
    private val exclude: Set<String>,
    private val nets: List<Cidr>,
    private val netsExclude: List<Cidr>,
    private val mode: IpsetMode,
) {
    class Cidr(private val net: Int, private val mask: Int) {
        fun contains(ip: Int) = (ip and mask) == net
    }

    val domainCount: Int get() = domains.size

    private fun matches(set: Set<String>, host: String): Boolean {
        var h = host.lowercase().trimEnd('.')
        while (true) {
            if (h in set) return true
            val i = h.indexOf('.')
            if (i < 0) return false
            h = h.substring(i + 1)
        }
    }

    fun shouldDesync(host: String?, ip: Int): Boolean {
        if (host != null && matches(exclude, host)) return false
        if (netsExclude.any { it.contains(ip) }) return false
        if (mode == IpsetMode.ANY) return true
        if (host != null && matches(domains, host)) return true
        return mode == IpsetMode.LOADED && nets.any { it.contains(ip) }
    }

    companion object {
        /** Домены на случай, если списки Flowseal ещё не скачаны. */
        val DEFAULT_DOMAINS = listOf(
            "youtube.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com", "googlevideo.com",
            "ytimg.com", "ggpht.com", "gvt1.com",
            "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordstatus.com",
        )

        private fun readLines(f: File): List<String> =
            runCatching { f.readLines() }.getOrDefault(emptyList())
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }

        private fun parseCidr(s: String): Cidr? {
            val parts = s.split('/')
            val octets = parts[0].split('.')
            if (octets.size != 4) return null
            var ip = 0
            for (o in octets) ip = (ip shl 8) or (o.toIntOrNull()?.takeIf { it in 0..255 } ?: return null)
            val bits = if (parts.size > 1) (parts[1].toIntOrNull() ?: return null) else 32
            if (bits !in 0..32) return null
            val mask = if (bits == 0) 0 else (-1 shl (32 - bits))
            return Cidr(ip and mask, mask)
        }

        fun load(paths: ZPaths, mode: IpsetMode): HostPolicy {
            val domains = HashSet<String>()
            val exclude = HashSet<String>()
            val nets = ArrayList<Cidr>()
            val netsEx = ArrayList<Cidr>()
            val files = paths.lists.listFiles { f -> f.name.endsWith(".txt") }?.toList() ?: emptyList()
            for (f in files) {
                val n = f.name.lowercase()
                when {
                    n.startsWith("list-") && n.contains("exclude") ->
                        readLines(f).forEach { if (it != Updater.PLACEHOLDER_DOMAIN) exclude += it.lowercase() }
                    n.startsWith("list-") ->
                        readLines(f).forEach { if (it != Updater.PLACEHOLDER_DOMAIN) domains += it.lowercase() }
                    n.startsWith("ipset-") && n.contains("exclude") ->
                        readLines(f).forEach { if (it != Updater.PLACEHOLDER_IP) parseCidr(it)?.let(netsEx::add) }
                    n == "ipset-all.txt" ->
                        readLines(f).forEach { if (it != Updater.PLACEHOLDER_IP) parseCidr(it)?.let(nets::add) }
                }
            }
            if (domains.isEmpty()) domains += DEFAULT_DOMAINS
            return HostPolicy(domains, exclude, nets, netsEx, mode)
        }
    }
}
