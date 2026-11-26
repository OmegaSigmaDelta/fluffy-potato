package dev.zapret.android.core

import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

/** Общий журнал для сервиса и интерфейса (они работают в одном процессе). */
object LogBus {
    private val _text = MutableStateFlow("")
    val text: StateFlow<String> = _text

    fun log(msg: String) {
        Log.i("Zapret", msg)
        _text.update { (it + "\n" + msg).trim().takeLast(20000) }
    }

    fun clear() { _text.value = "" }
}
