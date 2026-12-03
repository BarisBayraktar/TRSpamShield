package com.privacy.trspamshield

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            TrSpamShieldTheme {
                SpamShieldScreen()
            }
        }
    }
}

@Composable
private fun TrSpamShieldTheme(content: @Composable () -> Unit) {
    val darkTheme = isSystemInDarkTheme()
    val context = LocalContext.current
    val colorScheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = colorScheme, content = content)
}

private fun hasContactsPermission(context: Context): Boolean {
    return ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.READ_CONTACTS
    ) == PackageManager.PERMISSION_GRANTED
}

@Composable
fun SpamShieldScreen() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val roleManager = remember { context.getSystemService(RoleManager::class.java) }
    val isRoleAvailable = remember(roleManager) {
        roleManager?.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) == true
    }

    var hasRole by remember {
        mutableStateOf(roleManager?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true)
    }
    var hasContactsPerm by remember { mutableStateOf(hasContactsPermission(context)) }
    var settings by remember { mutableStateOf(TrSpamEngine.loadSettings(context)) }
    var logs by remember { mutableStateOf(TrSpamEngine.getBlockedLogs(context)) }

    var newRegex by remember { mutableStateOf("") }
    var regexError by remember { mutableStateOf<String?>(null) }
    var newWhitelist by remember { mutableStateOf("") }
    var whitelistError by remember { mutableStateOf<String?>(null) }
    var testNumber by remember { mutableStateOf("") }
    var contactsOnlyWarning by remember { mutableStateOf(false) }
    var pendingContactsOnlyEnable by remember { mutableStateOf(false) }
    var backupStatus by remember { mutableStateOf<String?>(null) }
    var backupIsError by remember { mutableStateOf(false) }

    fun updateSettings(updated: FilterSettings) {
        settings = updated
        TrSpamEngine.saveSettings(context, updated)
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            val result = runCatching {
                val json = SettingsBackup.exportToJson(settings)
                context.contentResolver.openOutputStream(uri)?.use { stream ->
                    stream.write(json.toByteArray(Charsets.UTF_8))
                } ?: error("Dosya yazılamadı")
            }
            backupIsError = result.isFailure
            backupStatus = if (result.isSuccess) {
                "Yedek başarıyla kaydedildi."
            } else {
                "Yedekleme başarısız: ${result.exceptionOrNull()?.localizedMessage ?: "Bilinmeyen hata"}"
            }
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val result = runCatching {
                val raw = context.contentResolver.openInputStream(uri)?.use { stream ->
                    stream.bufferedReader(Charsets.UTF_8).readText()
                } ?: error("Dosya okunamadı")
                SettingsBackup.importFromJson(raw).getOrThrow()
            }
            result.onSuccess { restored ->
                val needsPermForContactsOnly = restored.contactsOnlyMode && !hasContactsPerm
                val safeRestored = if (needsPermForContactsOnly) {
                    restored.copy(contactsOnlyMode = false)
                } else {
                    restored
                }
                updateSettings(safeRestored)
                backupIsError = false
                backupStatus = if (needsPermForContactsOnly) {
                    "Ayarlar geri yüklendi. Rehber izni olmadığı için Sadece Rehber Modu kapalı bırakıldı."
                } else {
                    "Ayarlar başarıyla geri yüklendi."
                }
            }.onFailure { err ->
                backupIsError = true
                backupStatus = "Geri yükleme başarısız: ${err.localizedMessage ?: "Geçersiz yedek dosyası"}"
            }
        }
    }

    val roleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        hasRole = roleManager?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
    }

    val contactsPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasContactsPerm = granted
        if (granted) {
            contactsOnlyWarning = false
            if (pendingContactsOnlyEnable) {
                updateSettings(settings.copy(contactsOnlyMode = true, allowContacts = true))
            }
        } else if (pendingContactsOnlyEnable) {
            contactsOnlyWarning = true
        }
        pendingContactsOnlyEnable = false
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                hasRole = roleManager?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
                hasContactsPerm = hasContactsPermission(context)
                logs = TrSpamEngine.getBlockedLogs(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    val normalizedWhitelist = remember(settings.whitelist) {
        settings.whitelist
            .map { TrSpamEngine.normalizeTrNumber(it) }
            .filter { it.isNotEmpty() }
            .toSet()
    }

    val testDecision = remember(testNumber, settings) {
        if (testNumber.isBlank()) {
            null
        } else {
            TrSpamEngine.evaluate(testNumber, isContact = false, settings = settings)
        }
    }

    Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Text(
                    text = "TRSpamShield",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "İnternet izni yok. Tüm filtreleme %100 cihaz içinde çalışır.",
                    style = MaterialTheme.typography.bodySmall
                )
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val roleStatusText = when {
                            !isRoleAvailable -> "Durum: Bu cihaz çağrı tarama rolünü desteklemiyor"
                            hasRole -> "Durum: Aktif ve Koruyor"
                            else -> "Durum: Etkin Değil"
                        }
                        Text(text = roleStatusText, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = if (hasContactsPerm) {
                                "Rehber İzni: Verildi"
                            } else {
                                "Rehber İzni: Verilmedi (Rehber koruması için gereklidir)"
                            },
                            style = MaterialTheme.typography.bodySmall
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (isRoleAvailable && !hasRole && roleManager != null) {
                                Button(onClick = {
                                    val intent = roleManager.createRequestRoleIntent(
                                        RoleManager.ROLE_CALL_SCREENING
                                    )
                                    roleLauncher.launch(intent)
                                }) {
                                    Text("Engelleyiciyi Etkinleştir")
                                }
                            }
                            if (!hasContactsPerm) {
                                OutlinedButton(onClick = {
                                    pendingContactsOnlyEnable = false
                                    contactsPermissionLauncher.launch(Manifest.permission.READ_CONTACTS)
                                }) {
                                    Text("Rehber İzni Ver")
                                }
                            }
                        }
                    }
                }
            }

            if ((settings.allowContacts || settings.contactsOnlyMode) && !hasContactsPerm) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer
                        )
                    ) {
                        Text(
                            text = if (settings.contactsOnlyMode) {
                                "Uyarı: Rehber izni verilmediği için Sadece Rehber Modu güvenlik amacıyla geçici olarak devre dışıdır."
                            } else {
                                "Uyarı: Rehber izni verilmeden kayıtlı kişileriniz tanınamaz."
                            },
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            }

            item {
                Text("Pazarlama & Operatör Filtreleri", fontWeight = FontWeight.Bold)
                ToggleRow("Tüm Operatörler (TT, Turkcell, Vodafone)", settings.blockAllOperators) {
                    updateSettings(settings.copy(blockAllOperators = it))
                }
                ToggleRow(
                    "TV & İnternet (Digiturk, D-Smart, Kablonet, Millenicom, TurkNet)",
                    settings.blockTvAndIsp
                ) {
                    updateSettings(settings.copy(blockTvAndIsp = it))
                }
                ToggleRow("Tüm 0850 Hatları", settings.block0850) {
                    updateSettings(settings.copy(block0850 = it))
                }
                ToggleRow("Tüm 444 Hatları", settings.block444) {
                    updateSettings(settings.copy(block444 = it))
                }
                ToggleRow("Tüm 0800 / 0900 Hatları", settings.block0800And0900) {
                    updateSettings(settings.copy(block0800And0900 = it))
                }
                ToggleRow(
                    "VoIP / Bayi Blokları (0212 9xx/70x, 0216 2xx/9xx, 0312 5xx/9xx — geniş kapsamlı)",
                    settings.blockVoipCallCenters
                ) {
                    updateSettings(settings.copy(blockVoipCallCenters = it))
                }
                ToggleRow("Gizli Numaralar", settings.blockHidden) {
                    updateSettings(settings.copy(blockHidden = it))
                }
                ToggleRow("Yurt Dışı (+90 Dışı) Aramalar", settings.blockForeign) {
                    updateSettings(settings.copy(blockForeign = it))
                }
                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                ToggleRow("Rehberimdeki Kişilere İzin Ver", settings.allowContacts) {
                    updateSettings(settings.copy(allowContacts = it))
                }
                ToggleRow("Sadece Rehber Modu (Kayıtsız Herkesi Engelle)", settings.contactsOnlyMode) { enabled ->
                    if (enabled && !hasContactsPerm) {
                        pendingContactsOnlyEnable = true
                        contactsPermissionLauncher.launch(Manifest.permission.READ_CONTACTS)
                    } else {
                        contactsOnlyWarning = false
                        updateSettings(
                            settings.copy(
                                contactsOnlyMode = enabled,
                                allowContacts = if (enabled) true else settings.allowContacts
                            )
                        )
                    }
                }
                if (contactsOnlyWarning) {
                    Text(
                        text = "Sadece Rehber Modu için önce Rehber İzni vermeniz gerekir.",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            item {
                Text("Özel Regex / Önek Engelle (Örn: ^0212444.*)", fontWeight = FontWeight.Bold)
                Row(
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newRegex,
                        onValueChange = {
                            newRegex = it
                            regexError = null
                        },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("^0212945.*") },
                        isError = regexError != null,
                        supportingText = regexError?.let { msg -> { Text(msg) } },
                        singleLine = true
                    )
                    Button(
                        modifier = Modifier.padding(top = 4.dp),
                        onClick = {
                            val trimmed = newRegex.trim()
                            when {
                                trimmed.isEmpty() -> regexError = "Bir ifade girin"
                                !TrSpamEngine.isValidRegex(trimmed) -> regexError = "Geçersiz regex ifadesi"
                                else -> {
                                    updateSettings(
                                        settings.copy(customRegexList = settings.customRegexList + trimmed)
                                    )
                                    newRegex = ""
                                    regexError = null
                                }
                            }
                        }
                    ) { Text("Ekle") }
                }
                settings.customRegexList.sorted().forEach { rule ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(rule, modifier = Modifier.weight(1f))
                        TextButton(onClick = {
                            updateSettings(settings.copy(customRegexList = settings.customRegexList - rule))
                        }) { Text("Sil") }
                    }
                }
            }

            item {
                Text("Beyaz Liste (Asla Engellenmez, Örn: Bankanız)", fontWeight = FontWeight.Bold)
                Row(
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newWhitelist,
                        onValueChange = {
                            newWhitelist = it
                            whitelistError = null
                        },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("08502220000") },
                        isError = whitelistError != null,
                        supportingText = whitelistError?.let { msg -> { Text(msg) } },
                        singleLine = true
                    )
                    Button(
                        modifier = Modifier.padding(top = 4.dp),
                        onClick = {
                            val trimmed = newWhitelist.trim()
                            if (TrSpamEngine.normalizeTrNumber(trimmed).isEmpty()) {
                                whitelistError = "Geçerli bir telefon numarası girin"
                            } else {
                                updateSettings(settings.copy(whitelist = settings.whitelist + trimmed))
                                newWhitelist = ""
                                whitelistError = null
                            }
                        }
                    ) { Text("Ekle") }
                }
                settings.whitelist.sorted().forEach { num ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(num, modifier = Modifier.weight(1f))
                        TextButton(onClick = {
                            updateSettings(settings.copy(whitelist = settings.whitelist - num))
                        }) { Text("Sil") }
                    }
                }
            }

            item {
                Text("Numara Test Et (Rehber Dışı Simülasyon)", fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = testNumber,
                    onValueChange = { testNumber = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("0850 222 12 22 veya +44 20 7946 0958") },
                    singleLine = true
                )
                testDecision?.let { decision ->
                    Text(
                        text = if (decision.shouldBlock) {
                            "Sonuç: Engellenir — ${decision.reason}"
                        } else {
                            "Sonuç: İzin Verilir — ${decision.reason}"
                        },
                        color = if (decision.shouldBlock) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.primary
                        },
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
            }

            item {
                Text("Yedekleme ve Geri Yükleme", fontWeight = FontWeight.Bold)
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Android Otomatik Yedekleme etkin: ayarlar, özel kurallar ve beyaz liste cihaz değişiminde otomatik aktarılır (arama kayıtları cihazda kalır).",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = {
                                exportBackupLauncher.launch("trspamshield-backup.json")
                            }) {
                                Text("Yedekle (JSON)")
                            }
                            OutlinedButton(onClick = {
                                importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                            }) {
                                Text("Geri Yükle")
                            }
                        }
                        backupStatus?.let { msg ->
                            Text(
                                text = msg,
                                color = if (backupIsError) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.primary
                                },
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Son Engellenen Aramalar", fontWeight = FontWeight.Bold)
                    Row {
                        if (logs.isNotEmpty()) {
                            TextButton(onClick = {
                                TrSpamEngine.clearBlockedLogs(context)
                                logs = emptyList()
                            }) {
                                Text("Temizle")
                            }
                        }
                        TextButton(onClick = { logs = TrSpamEngine.getBlockedLogs(context) }) {
                            Text("Yenile")
                        }
                    }
                }
            }

            if (logs.isEmpty()) {
                item { Text("Henüz engellenen arama yok.", style = MaterialTheme.typography.bodySmall) }
            } else {
                items(logs) { log ->
                    val entry = remember(log) { TrSpamEngine.parseBlockedLog(log) }
                    val canWhitelist = entry != null &&
                        entry.number != "Gizli Numara" &&
                        TrSpamEngine.normalizeTrNumber(entry.number).let {
                            it.isNotEmpty() && it !in normalizedWhitelist
                        }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = log,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                        if (canWhitelist && entry != null) {
                            TextButton(onClick = {
                                updateSettings(settings.copy(whitelist = settings.whitelist + entry.number))
                            }) {
                                Text("Beyaz Liste")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
