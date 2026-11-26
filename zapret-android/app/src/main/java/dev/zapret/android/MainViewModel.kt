package dev.zapret.android

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.zapret.android.core.DesyncStrategy
import dev.zapret.android.core.IpsetMode
import dev.zapret.android.core.LogBus
import dev.zapret.android.core.Presets
import dev.zapret.android.core.ZapretController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class UiState(
    val running: Boolean = false,
    val busy: String? = null,
    val strategies: List<DesyncStrategy> = emptyList(),
    val selectedId: String = Presets.DEFAULT.id,
    val autoSelect: Boolean = true,
    val tunedTitle: String? = null,
    val network: String = "none",
    val strategiesVersion: String? = null,
    val flowsealInfo: String? = null,
    val gameFilter: Boolean = false,
    val ipsetMode: IpsetMode = IpsetMode.NONE,
    val autostart: Boolean = false,
    val log: String = "",
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    val ctl = ZapretController(app)
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    init {
        viewModelScope.launch { ZapretVpnService.running.collect { r -> _state.update { it.copy(running = r) } } }
        viewModelScope.launch { LogBus.text.collect { t -> _state.update { it.copy(log = t) } } }
        reloadLocal()
    }

    fun reloadLocal() {
        viewModelScope.launch {
            val s = ctl.settings
            val (cands, tuned, net) = withContext(Dispatchers.IO) {
                Triple(ctl.candidates(), ctl.tunedStrategy(), ctl.networkKey())
            }
            _state.update {
                it.copy(
                    strategies = cands.list,
                    selectedId = if (cands.list.any { c -> c.id == s.strategy }) s.strategy else Presets.DEFAULT.id,
                    autoSelect = s.autoSelect,
                    tunedTitle = tuned?.title,
                    network = net,
                    strategiesVersion = s.strategiesVersion,
                    flowsealInfo = if (cands.flowsealTotal > 0)
                        "Flowseal: переведено ${cands.flowsealMapped} из ${cands.flowsealTotal}" else null,
                    gameFilter = s.gameFilter,
                    ipsetMode = s.ipsetMode,
                    autostart = s.autostart,
                )
            }
        }
    }

    private fun log(msg: String) = LogBus.log(msg)

    private fun task(title: String, block: suspend () -> Unit) {
        if (_state.value.busy != null) return
        viewModelScope.launch {
            _state.update { it.copy(busy = title) }
            try {
                block()
            } catch (e: Exception) {
                log("✖ ${e.message ?: e.javaClass.simpleName}")
            } finally {
                _state.update { it.copy(busy = null) }
                reloadLocal()
            }
        }
    }

    private val progress: (String) -> Unit = { msg -> log(msg) }

    /** Разрешение VPN уже получено (см. MainActivity). */
    fun startVpn() {
        viewModelScope.launch(Dispatchers.IO) { ctl.start() }
    }

    fun stopVpn() {
        viewModelScope.launch(Dispatchers.IO) { ctl.stop() }
    }

    /** Применяет изменения на лету, если обход уже работает. */
    private fun restartIfRunning() {
        if (!_state.value.running) return
        viewModelScope.launch(Dispatchers.IO) { ctl.restart() }
    }

    fun select(id: String) {
        ctl.settings.strategy = id
        ctl.settings.autoSelect = false
        reloadLocal()
        restartIfRunning()
    }

    fun setAutoSelect(v: Boolean) {
        ctl.settings.autoSelect = v
        reloadLocal()
        restartIfRunning()
    }

    /** Остановить VPN (пробные соединения должны идти напрямую), подобрать стратегию, запустить снова. */
    fun tune() = task("Подбор стратегии…") {
        val wasRunning = _state.value.running
        withContext(Dispatchers.IO) {
            if (wasRunning) {
                ctl.stop()
                val t0 = System.currentTimeMillis()
                while (ZapretVpnService.running.value && System.currentTimeMillis() - t0 < 4000) Thread.sleep(100)
            }
            val best = ctl.tune(progress)
            if (best != null) ctl.settings.autoSelect = true
        }
        if (wasRunning) withContext(Dispatchers.IO) { ctl.start() }
    }

    fun setGameFilter(v: Boolean) { ctl.settings.gameFilter = v; reloadLocal(); restartIfRunning() }
    fun setIpsetMode(v: IpsetMode) { ctl.settings.ipsetMode = v; reloadLocal(); restartIfRunning() }
    fun setAutostart(v: Boolean) { ctl.settings.autostart = v; reloadLocal() }

    fun updateStrategies() = task("Обновление списков…") {
        val r = withContext(Dispatchers.IO) { ctl.updater.updateStrategies(progress) }
        log("✔ Списки обновлены до ${r.version}. ${r.message}")
        restartIfRunning()
    }

    fun loadUserHostlist(): String = ctl.readUserHostlist()

    fun saveUserHostlist(text: String) {
        ctl.writeUserHostlist(text)
        log("Свой список доменов сохранён")
        restartIfRunning()
    }

    fun clearLog() = LogBus.clear()
}
