package com.privacy.trspamshield

import android.Manifest
import android.app.role.RoleManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    SpamShieldScreen()
                }
            }
        }
    }
}

@Composable
fun SpamShieldScreen() {
    val context = LocalContext.current
    val roleManager = remember { context.getSystemService(RoleManager::class.java) }

    var hasRole by remember { mutableStateOf(roleManager.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)) }
    var settings by remember { mutableStateOf(TrSpamEngine.loadSettings(context)) }
    var logs by remember { mutableStateOf(TrSpamEngine.getBlockedLogs(context)) }
    var newRegex by remember { mutableStateOf("") }
    var newWhitelist by remember { mutableStateOf("") }

    val roleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        hasRole = roleManager.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
    }

    val contactsPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    fun updateSettings(updated: FilterSettings) {
        settings = updated
        TrSpamEngine.saveSettings(context, updated)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text(
                text = "TRSpamShield v2 (Tam Koruma)",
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
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (hasRole) "Durum: Aktif ve Koruyor" else "Durum: Etkin Değil",
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!hasRole) {
                            Button(onClick = {
                                val intent = roleManager.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING)
                                roleLauncher.launch(intent)
                            }) {
                                Text("Engelleyiciyi Etkinleştir")
                            }
                        }
                        OutlinedButton(onClick = {
                            contactsPermissionLauncher.launch(Manifest.permission.READ_CONTACTS)
                        }) {
                            Text("Rehber İzni")
                        }
                    }
                }
            }
        }

        item {
            Text("Pazarlama & Operatör Filtreleri", fontWeight = FontWeight.Bold)
            ToggleRow("Tüm Operatörler (TT, Turkcell, Vodafone)", settings.blockAllOperators) {
                updateSettings(settings.copy(blockAllOperators = it))
            }
            ToggleRow("TV & İnternet (Digiturk, D-Smart, Kablonet, Millenicom, TurkNet)", settings.blockTvAndIsp) {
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
            ToggleRow("VoIP / Bayi Çağrı Merkezleri (0212 9xx, 0216 2xx/9xx, 0312 5xx/9xx)", settings.blockVoipCallCenters) {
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
            ToggleRow("Sadece Rehber Modu (Kayıtsız Herkesi Engelle)", settings.contactsOnlyMode) {
                updateSettings(settings.copy(contactsOnlyMode = it))
            }
        }

        item {
            Text("Özel Regex / Önek Engelle (Örn: ^212444.*)", fontWeight = FontWeight.Bold)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = newRegex,
                    onValueChange = { newRegex = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("^212945.*") },
                    singleLine = true
                )
                Button(onClick = {
                    if (newRegex.isNotBlank()) {
                        updateSettings(settings.copy(customRegexList = settings.customRegexList + newRegex.trim()))
                        newRegex = ""
                    }
                }) { Text("Ekle") }
            }
            settings.customRegexList.forEach { rule ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(rule)
                    TextButton(onClick = {
                        updateSettings(settings.copy(customRegexList = settings.customRegexList - rule))
                    }) { Text("Sil") }
                }
            }
        }

        item {
            Text("Beyaz Liste (Asla Engellenmez, Örn: Bankanız)", fontWeight = FontWeight.Bold)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = newWhitelist,
                    onValueChange = { newWhitelist = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("08502220000") },
                    singleLine = true
                )
                Button(onClick = {
                    if (newWhitelist.isNotBlank()) {
                        updateSettings(settings.copy(whitelist = settings.whitelist + newWhitelist.trim()))
                        newWhitelist = ""
                    }
                }) { Text("Ekle") }
            }
            settings.whitelist.forEach { num ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(num)
                    TextButton(onClick = {
                        updateSettings(settings.copy(whitelist = settings.whitelist - num))
                    }) { Text("Sil") }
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
                TextButton(onClick = { logs = TrSpamEngine.getBlockedLogs(context) }) {
                    Text("Yenile")
                }
            }
        }

        if (logs.isEmpty()) {
            item { Text("Henüz engellenen arama yok.", style = MaterialTheme.typography.bodySmall) }
        } else {
            items(logs) { log ->
                Text(text = log, style = MaterialTheme.typography.bodySmall)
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
