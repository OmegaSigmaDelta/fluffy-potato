package dev.zapret.android.core

import java.io.InputStream
import java.util.zip.ZipInputStream

/** Потоковое чтение zip без сторонних библиотек. */
object Archives {

    /** Обходит записи zip. visitor(путь, поток) возвращает false, чтобы остановиться. */
    fun walkZip(input: InputStream, visitor: (path: String, data: InputStream) -> Boolean) {
        ZipInputStream(input.buffered()).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                if (!e.isDirectory) {
                    if (!visitor(e.name, NonClosing(zis))) return
                }
            }
        }
    }

    private class NonClosing(private val src: InputStream) : InputStream() {
        override fun read(): Int = src.read()
        override fun read(b: ByteArray, off: Int, len: Int): Int = src.read(b, off, len)
        override fun close() {}
    }
}
