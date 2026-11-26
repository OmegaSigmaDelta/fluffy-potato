package dev.zapret.android

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.zapret.android.core.DesyncStrategy
import dev.zapret.android.core.IpsetMode

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    private val vpnLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) vm.startVpn()
        else dev.zapret.android.core.LogBus.log("✖ VPN-разрешение не выдано — без него обход не запустить")
    }
    private val notifLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    /** Запрашивает согласие на VPN (один раз) и запускает обход. */
    private fun requestStart() {
        val i = VpnService.prepare(this)
        if (i != null) vpnLauncher.launch(i) else vm.startVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        setContent {
            ZapretTheme {
                MainScreen(vm, onToggle = { if (vm.state.value.running) vm.stopVpn() else requestStart() })
            }
        }
    }

    override fun onResume() {
        super.onResume()
        vm.reloadLocal()
    }
}

@Composable
fun ZapretTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val ctx = LocalContext.current
    val scheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (dark) dynamicDarkColorScheme(ctx) else dynamicLightColorScheme(ctx)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = scheme, content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(vm: MainViewModel, onToggle: () -> Unit) {
    val s by vm.state.collectAsStateWithLifecycle()
    var editList by remember { mutableStateOf(false) }

    Scaffold(
        topBar = { TopAppBar(title = { Text("Zapret", fontWeight = FontWeight.Bold) }) }
    ) { pad ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(pad),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item { StatusCard(s, onToggle) }
            item { StrategyCard(s, vm) }
            item { FiltersCard(s, vm) { editList = true } }
            item { ListsCard(s, vm) }
            item { InfoCard() }
            item { LogCard(s, vm) }
        }
    }

    if (editList) UserListDialog(
        initial = remember { vm.loadUserHostlist() },
        onDismiss = { editList = false },
        onSave = { vm.saveUserHostlist(it); editList = false }
    )
}

@Composable
private fun StatusCard(s: UiState, onToggle: () -> Unit) {
    val color by animateColorAsState(
        if (s.running) Color(0xFF2E7D32) else MaterialTheme.colorScheme.outline, label = "status"
    )
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Surface(shape = CircleShape, color = color, modifier = Modifier.size(14.dp)) {}
            Spacer(Modifier.height(8.dp))
            Text(if (s.running) "Обход работает" else "Обход выключен", style = MaterialTheme.typography.headlineSmall)
            Text(
                "Root не нужен: работает как локальный VPN на устройстве",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 4.dp)
            )
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = onToggle,
                enabled = s.busy == null,
                modifier = Modifier.fillMaxWidth().height(56.dp),
                colors = if (s.running) ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                else ButtonDefaults.buttonColors()
            ) {
                if (s.busy != null) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = LocalContentColor.current)
                    Spacer(Modifier.width(10.dp)); Text(s.busy)
                } else {
                    Icon(if (s.running) Icons.Default.Close else Icons.Default.PlayArrow, null)
                    Spacer(Modifier.width(8.dp))
                    Text(if (s.running) "Остановить" else "Запустить", fontSize = 18.sp)
                }
            }
            if (!s.running && s.autoSelect && s.tunedTitle == null) Text(
                "При первом запуске стратегия подберётся автоматически (около минуты).",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 8.dp)
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun StrategyCard(s: UiState, vm: MainViewModel) {
    var expanded by remember { mutableStateOf(false) }
    val busy = s.busy != null
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text("Стратегия", style = MaterialTheme.typography.titleMedium)
            SwitchRow(
                "Автоподбор",
                "Проверяет стратегии на YouTube и Discord и выбирает рабочую для текущей сети (Wi-Fi / мобильная)",
                s.autoSelect, !busy, vm::setAutoSelect
            )
            if (s.autoSelect) {
                Text(
                    "Сейчас (${networkName(s.network)}): " + (s.tunedTitle ?: "ещё не подбиралась"),
                    style = MaterialTheme.typography.bodyMedium
                )
            } else {
                ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { if (!busy) expanded = it }) {
                    OutlinedTextField(
                        value = s.strategies.firstOrNull { it.id == s.selectedId }?.title ?: s.selectedId,
                        onValueChange = {},
                        readOnly = true,
                        singleLine = true,
                        trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded) },
                        modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).fillMaxWidth()
                    )
                    ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                        s.strategies.forEach { st: DesyncStrategy ->
                            DropdownMenuItem(
                                text = { Text(st.title) },
                                leadingIcon = { if (st.id == s.selectedId) Icon(Icons.Default.Check, null) },
                                onClick = { expanded = false; vm.select(st.id) }
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            FilledTonalButton(onClick = vm::tune, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Search, null); Spacer(Modifier.width(6.dp)); Text("Подобрать сейчас")
            }
            Text(
                "Подбор сам выключит обход на время проверки. Результат подробно пишется в журнал.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 6.dp)
            )
        }
    }
}

private fun networkName(key: String) = when (key) {
    "wifi" -> "Wi-Fi"
    "cell" -> "мобильная сеть"
    "none" -> "нет сети"
    else -> key
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun FiltersCard(s: UiState, vm: MainViewModel, onEditList: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text("Настройки", style = MaterialTheme.typography.titleMedium)
            SwitchRow("Game Filter", "Применять обход и к TLS-соединениям на портах выше 1023", s.gameFilter, s.busy == null, vm::setGameFilter)
            SwitchRow("Автозапуск", "Включать обход после перезагрузки, если был включён (нужно разрешение VPN)", s.autostart, true, vm::setAutostart)
            Spacer(Modifier.height(8.dp))
            Text("IPSet Filter", style = MaterialTheme.typography.bodyLarge)
            Text("none — только домены из списков, loaded — ещё и IP из ipset-all, any — всё подряд", style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(6.dp))
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                IpsetMode.entries.forEachIndexed { i, m ->
                    SegmentedButton(
                        selected = s.ipsetMode == m,
                        onClick = { vm.setIpsetMode(m) },
                        enabled = s.busy == null,
                        shape = SegmentedButtonDefaults.itemShape(i, IpsetMode.entries.size)
                    ) { Text(m.title) }
                }
            }
            Spacer(Modifier.height(12.dp))
            OutlinedButton(onClick = onEditList, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Edit, null); Spacer(Modifier.width(6.dp)); Text("Свои домены (list-general-user)")
            }
        }
    }
}

@Composable
private fun SwitchRow(title: String, sub: String, checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = checked, onCheckedChange = onChange, enabled = enabled)
    }
}

@Composable
private fun ListsCard(s: UiState, vm: MainViewModel) {
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Списки и стратегии Flowseal", style = MaterialTheme.typography.titleMedium)
                Text(s.strategiesVersion ?: "не загружены (используются встроенные)", style = MaterialTheme.typography.bodyMedium)
                s.flowsealInfo?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                Text("Источник: github.com/Flowseal", style = MaterialTheme.typography.bodySmall)
            }
            FilledTonalButton(onClick = vm::updateStrategies, enabled = s.busy == null) {
                Icon(Icons.Default.Refresh, null); Spacer(Modifier.width(6.dp)); Text("Обновить")
            }
        }
    }
}

@Composable
private fun InfoCard() {
    OutlinedCard(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
            Icon(Icons.Default.Info, null, Modifier.padding(end = 12.dp, top = 2.dp))
            Column(Modifier.weight(1f)) {
                Text("Как это работает", style = MaterialTheme.typography.titleSmall)
                Text(
                    "Трафик обрабатывается прямо на телефоне, на сторонние серверы он не уходит. " +
                        "DNS-запросы идут через встроенный DNS-over-HTTPS, поэтому «Частный DNS» включать не нужно. " +
                        "QUIC (UDP/443) блокируется, чтобы YouTube перешёл на TCP. IPv6 отключён на время работы обхода.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
private fun LogCard(s: UiState, vm: MainViewModel) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Журнал", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                IconButton(onClick = vm::clearLog) { Icon(Icons.Default.Delete, "Очистить") }
            }
            SelectionContainer {
                Text(
                    s.log.ifBlank { "Пусто" },
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )
            }
        }
    }
}

@Composable
private fun UserListDialog(initial: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var text by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Свои домены") },
        text = {
            Column {
                Text("По одному на строку. Поддомены учитываются автоматически.", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    placeholder = { Text("example.com") },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 160.dp, max = 320.dp),
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)
                )
            }
        },
        confirmButton = { TextButton(onClick = { onSave(text) }) { Text("Сохранить") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } }
    )
}
