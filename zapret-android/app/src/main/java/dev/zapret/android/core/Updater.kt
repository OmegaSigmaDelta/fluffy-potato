package dev.zapret.android.core

import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Загрузка стратегий и списков доменов/IP из официального репозитория Flowseal.
 */
class Updater(private val paths: ZPaths, private val settings: Settings) {

    companion object {
        const val STRATEGY_REPO = "Flowseal/zapret-discord-youtube"

        /** Заглушки, которые Flowseal кладёт в пользовательские списки (пустой список = «всё»). */
        const val PLACEHOLDER_DOMAIN = "domain.example.abc"
        const val PLACEHOLDER_IP = "203.0.113.113/32"
        val USER_LISTS = mapOf(
            "list-general-user.txt" to PLACEHOLDER_DOMAIN,
            "list-exclude-user.txt" to PLACEHOLDER_DOMAIN,
            "ipset-exclude-user.txt" to PLACEHOLDER_IP,
        )
    }

    data class Result(val version: String, val message: String)

    // ---------------- стратегии ----------------

    /** Скачивает последний релиз Flowseal (или ветку main, если API недоступен) и раскладывает файлы. */
    fun updateStrategies(progress: (String) -> Unit): Result {
        progress("Проверяю последний релиз $STRATEGY_REPO…")
        val (version, zipUrl) = try {
            val tag = JSONObject(httpText("https://api.github.com/repos/$STRATEGY_REPO/releases/latest"))
                .getString("tag_name")
            tag to "https://codeload.github.com/$STRATEGY_REPO/zip/refs/tags/$tag"
        } catch (e: Exception) {
            progress("API GitHub недоступен (${e.message}), беру ветку main")
            "main" to "https://codeload.github.com/$STRATEGY_REPO/zip/refs/heads/main"
        }

        val staging = File(paths.root, "staging").apply { deleteRecursively(); mkdirs() }
        val sStr = File(staging, "strategies").apply { mkdirs() }
        val sLists = File(staging, "lists").apply { mkdirs() }
        var nStr = 0; var nLists = 0

        progress("Скачиваю $version…")
        httpStream(zipUrl) { input ->
            Archives.walkZip(input) { fullPath, data ->
                // в архиве всё лежит в папке "zapret-discord-youtube-<tag>/"
                val rel = fullPath.substringAfter('/', "")
                val fileName = rel.substringAfterLast('/')
                when {
                    !rel.contains('/') && rel.startsWith("general", true) && rel.endsWith(".bat", true) -> {
                        File(sStr, fileName).outputStream().use { data.copyTo(it) }; nStr++
                    }
                    rel.startsWith("lists/") && fileName.endsWith(".txt") -> {
                        File(sLists, fileName).outputStream().use { data.copyTo(it) }; nLists++
                    }
                }
                true
            }
        }
        if (nStr == 0) {
            staging.deleteRecursively()
            throw IllegalStateException("В архиве не найдено ни одной стратегии general*.bat")
        }

        // Сохраняем пользовательские списки
        paths.lists.listFiles()?.filter { it.name.endsWith("-user.txt") }?.forEach {
            it.copyTo(File(sLists, it.name), overwrite = true)
        }
        for (d in listOf(paths.strategies, paths.lists)) d.deleteRecursively()
        sStr.renameTo(paths.strategies); sLists.renameTo(paths.lists)
        staging.deleteRecursively()

        settings.strategiesVersion = version
        return Result(version, "Стратегий: $nStr, списков: $nLists")
    }

    /** Создаёт отсутствующие пользовательские списки (с заглушками, как у Flowseal). */
    fun prepareLists() {
        paths.lists.mkdirs()
        for ((name, placeholder) in USER_LISTS) {
            val f = File(paths.lists, name)
            if (!f.exists() || f.length() == 0L) f.writeText(placeholder + "\n")
        }
    }

    // ---------------- HTTP ----------------

    private fun open(url: String): HttpURLConnection {
        var u = url
        repeat(5) {
            val c = URL(u).openConnection() as HttpURLConnection
            c.connectTimeout = 15000
            c.readTimeout = 60000
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "ZapretAndroid/1.0")
            c.setRequestProperty("Accept", "application/vnd.github+json, */*")
            val code = c.responseCode
            if (code in 300..399) {
                u = URL(URL(u), c.getHeaderField("Location")).toString(); c.disconnect()
            } else if (code != 200) {
                c.disconnect(); throw IllegalStateException("HTTP $code: $u")
            } else return c
        }
        throw IllegalStateException("Слишком много перенаправлений: $url")
    }

    private fun httpText(url: String): String {
        val c = open(url)
        return try { c.inputStream.bufferedReader().readText() } finally { c.disconnect() }
    }

    private fun httpStream(url: String, block: (InputStream) -> Unit) {
        val c = open(url)
        try { c.inputStream.use(block) } finally { c.disconnect() }
    }
}
