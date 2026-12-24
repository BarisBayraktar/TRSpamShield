package com.privacy.trspamshield

import android.Manifest
import android.app.role.RoleManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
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
import androidx.compose.material3.AlertDialog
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.Arrays
import java.util.concurrent.Executors

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            TrSpamShieldTheme {
                SpamShieldScreen(activity = this)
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

private object SensitiveClipboardCleaner {
    private const val CLEAR_DELAY_MS = 60_000L
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingClear: Runnable? = null

    fun copyAndScheduleClear(context: Context, label: String, text: String) {
        val appContext = context.applicationContext
        val clipboard = appContext.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)

        pendingClear?.let { mainHandler.removeCallbacks(it) }
        val task = Runnable {
            runCatching {
                val current = clipboard.primaryClip?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)?.text?.toString()
                if (current == text) {
                    clipboard.clearPrimaryClip()
                }
            }
            pendingClear = null
        }
        pendingClear = task
        mainHandler.postDelayed(task, CLEAR_DELAY_MS)
    }
}

private fun copySensitiveText(context: Context, label: String, text: String) {
    SensitiveClipboardCleaner.copyAndScheduleClear(context, label, text)
}

private fun openUrlInBrowser(context: Context, url: String) {
    if (!OnlineSpamLookup.isAllowedBrowserUrl(url)) return
    runCatching {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }
}

private fun formatPassphraseTwoLines(passphrase: String): String {
    val groups = passphrase.split(' ')
    if (groups.size != 6) return passphrase
    return "${groups.take(3).joinToString(" ")}\n${groups.drop(3).joinToString(" ")}"
}

@Composable
fun SpamShieldScreen(activity: FragmentActivity) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val roleManager = remember { context.getSystemService(RoleManager::class.java) }
    val ioExecutor = remember { Executors.newSingleThreadExecutor() }
    val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }
    val isRoleAvailable = remember(roleManager) {
        roleManager?.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) == true
    }

    var hasRole by remember {
        mutableStateOf(roleManager?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true)
    }
    var hasContactsPerm by remember { mutableStateOf(hasContactsPermission(context)) }
    var canUseDeviceAuth by remember { mutableStateOf(BackupKeyVault.canAuthenticate(context)) }
    var useBiometricBackup by remember { mutableStateOf(BackupKeyVault.isBiometricBackupEnabled(context)) }
    var hasVaultKey by remember { mutableStateOf(BackupKeyVault.hasStoredPassphrase(context)) }
    var settings by remember { mutableStateOf(TrSpamEngine.loadSettings(context)) }
    var logs by remember { mutableStateOf(TrSpamEngine.getBlockedLogs(context)) }
    var cacheCount by remember { mutableIntStateOf(SpamLookupCache.getFreshCount(context)) }

    var newRegex by remember { mutableStateOf("") }
    var regexError by remember { mutableStateOf<String?>(null) }
    var newWhitelist by remember { mutableStateOf("") }
    var whitelistError by remember { mutableStateOf<String?>(null) }
    var testNumber by remember { mutableStateOf("") }
    var isOnlineTestBusy by remember { mutableStateOf(false) }
    var onlineTestResult by remember { mutableStateOf<OnlineLookupResult?>(null) }
    var browserLookupNumber by remember { mutableStateOf<String?>(null) }
    var contactsOnlyWarning by remember { mutableStateOf(false) }
    var pendingContactsOnlyEnable by remember { mutableStateOf(false) }
    var onlineLookupPermWarning by remember { mutableStateOf(false) }
    var pendingOnlineLookupEnable by remember { mutableStateOf(false) }
    var showOnlineConsentDialog by remember { mutableStateOf(false) }
    var proxyHostInput by remember { mutableStateOf(settings.customProxyHost) }
    var proxyPortInput by remember { mutableStateOf(settings.customProxyPort.toString()) }
    var proxyInputError by remember { mutableStateOf<String?>(null) }
    var isProxyTestBusy by remember { mutableStateOf(false) }
    var proxyTestStatus by remember { mutableStateOf<String?>(null) }
    var proxyTestIsError by remember { mutableStateOf(false) }

    var backupStatus by remember { mutableStateOf<String?>(null) }
    var backupIsError by remember { mutableStateOf(false) }
    var isBackupBusy by remember { mutableStateOf(false) }
    var pendingExportPassphrase by remember { mutableStateOf<String?>(null) }
    var showManualExportDialog by remember { mutableStateOf(false) }
    var recoveryCodeToShow by remember { mutableStateOf<String?>(null) }
    var passphraseCopied by remember { mutableStateOf(false) }
    var pendingImportBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingLegacyImportSettings by remember { mutableStateOf<FilterSettings?>(null) }
    var restorePassphrase by remember { mutableStateOf("") }
    var restoreDialogError by remember { mutableStateOf<String?>(null) }
    var restoreDialogHint by remember { mutableStateOf<String?>(null) }

    fun updateSettings(updated: FilterSettings) {
        settings = updated
        TrSpamEngine.saveSettings(context, updated)
    }

    fun applyRestoredSettings(restored: FilterSettings, fromLegacyPlaintext: Boolean = false) {
        val disabledContactsOnly = restored.contactsOnlyMode && !hasContactsPerm
        val disabledOnlineLookup = restored.onlineLookupEnabled && !hasContactsPerm
        val safeRestored = TrSpamEngine.resolveEffectiveSettings(restored, hasContactsPerm)
        updateSettings(safeRestored)
        proxyHostInput = safeRestored.customProxyHost
        proxyPortInput = safeRestored.customProxyPort.toString()
        proxyInputError = null
        proxyTestStatus = null
        backupIsError = false
        val prefix = if (fromLegacyPlaintext) {
            "Eski şifresiz yedek geri yüklendi."
        } else {
            "Şifreli yedek başarıyla geri yüklendi."
        }
        backupStatus = when {
            disabledContactsOnly && disabledOnlineLookup ->
                "$prefix Rehber izni olmadığı için Sadece Rehber Modu ve Çevrimiçi Sorgu kapalı bırakıldı."
            disabledContactsOnly ->
                "$prefix Rehber izni olmadığı için Sadece Rehber Modu kapalı bırakıldı."
            disabledOnlineLookup ->
                "$prefix Rehber izni olmadığı için Çevrimiçi Sorgu kapalı bırakıldı."
            else -> prefix
        }
    }

    fun clearPendingImport() {
        pendingImportBytes?.let { Arrays.fill(it, 0.toByte()) }
        pendingImportBytes = null
        restorePassphrase = ""
        restoreDialogError = null
        restoreDialogHint = null
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val passphrase = pendingExportPassphrase
        pendingExportPassphrase = null
        showManualExportDialog = false
        passphraseCopied = false
        if (uri != null && passphrase != null) {
            val snapshot = settings
            isBackupBusy = true
            backupIsError = false
            backupStatus = "Yedek şifreleniyor..."
            ioExecutor.execute {
                val result = runCatching {
                    val encrypted = SettingsBackup.encryptBackup(snapshot, passphrase)
                    context.contentResolver.openOutputStream(uri)?.use { stream ->
                        stream.write(encrypted)
                    } ?: error("Dosya yazılamadı")
                }
                mainExecutor.execute {
                    isBackupBusy = false
                    backupIsError = result.isFailure
                    backupStatus = if (result.isSuccess) {
                        if (canUseDeviceAuth && useBiometricBackup && hasVaultKey) {
                            "Şifreli yedek (.trsb) kaydedildi. Yeni cihaza geçmek için '30 Haneli Kurtarma Kodunu Göster' ile kodu saklayabilirsiniz."
                        } else {
                            "Şifreli yedek (.trsb) kaydedildi. 30 haneli parolanızı güvenli bir yerde saklayın."
                        }
                    } else {
                        "Yedekleme başarısız: ${result.exceptionOrNull()?.localizedMessage ?: "Bilinmeyen hata"}"
                    }
                }
            }
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            isBackupBusy = true
            backupIsError = false
            backupStatus = "Yedek dosyası okunuyor..."
            ioExecutor.execute {
                val readResult = runCatching {
                    context.contentResolver.openInputStream(uri)?.use { stream ->
                        SettingsBackup.readBoundedBytes(stream)
                    } ?: error("Dosya okunamadı")
                }
                mainExecutor.execute {
                    isBackupBusy = false
                    readResult.onSuccess { bytes ->
                        if (SettingsBackup.isEncryptedBackup(bytes)) {
                            clearPendingImport()
                            if (canUseDeviceAuth && useBiometricBackup && BackupKeyVault.hasStoredPassphrase(context)) {
                                backupStatus = "Biyometrik / PIN doğrulaması bekleniyor..."
                                BackupKeyVault.authenticate(
                                    activity = activity,
                                    title = "Şifreli Yedeği Aç",
                                    subtitle = "Parmak izi veya cihaz PIN'i ile doğrulayın",
                                    onSuccess = {
                                        val vaultResult = BackupKeyVault.loadPassphrase(context)
                                        vaultResult.onSuccess { storedPassphrase ->
                                            val dataCopy = bytes.copyOf()
                                            isBackupBusy = true
                                            backupIsError = false
                                            backupStatus = "Şifreli yedek çözülüyor..."
                                            ioExecutor.execute {
                                                val decrypted = SettingsBackup.decryptBackup(dataCopy, storedPassphrase)
                                                Arrays.fill(dataCopy, 0.toByte())
                                                mainExecutor.execute {
                                                    isBackupBusy = false
                                                    decrypted.onSuccess { restored ->
                                                        Arrays.fill(bytes, 0.toByte())
                                                        applyRestoredSettings(restored)
                                                    }.onFailure {
                                                        // Yedek başka bir cihazda oluşturulmuş olabilir: 30 haneli kurtarma kodu sor
                                                        pendingImportBytes = bytes
                                                        restoreDialogHint = "Bu cihazdaki anahtar eşleşmedi (farklı cihaz yedeği olabilir). 30 haneli kurtarma kodunu girin."
                                                        backupStatus = null
                                                    }
                                                }
                                            }
                                        }.onFailure {
                                            pendingImportBytes = bytes
                                            restoreDialogHint = "Kayıtlı anahtar okunamadı. 30 haneli kurtarma kodunu girin."
                                            backupStatus = null
                                        }
                                    },
                                    onCancel = {
                                        // İptal ederse isterse elle kurtarma kodu girebilsin
                                        pendingImportBytes = bytes
                                        restoreDialogHint = "Doğrulama iptal edildi. İsterseniz 30 haneli kurtarma kodunu girerek açabilirsiniz."
                                        backupStatus = null
                                    },
                                    onError = { msg ->
                                        pendingImportBytes = bytes
                                        restoreDialogHint = "Doğrulama başarısız ($msg). 30 haneli kurtarma kodunu girin."
                                        backupStatus = null
                                    }
                                )
                            } else {
                                pendingImportBytes = bytes
                                restoreDialogHint = "Yedeği oluştururken aldığınız 30 haneli kurtarma kodunu girin (boşluklar yok sayılır)."
                                backupStatus = null
                            }
                        } else {
                            // Eski şifresiz JSON yedekleri: bütünlük doğrulanamadığı için kullanıcı onayı iste
                            val plainResult = SettingsBackup.importFromJson(String(bytes, Charsets.UTF_8))
                            Arrays.fill(bytes, 0.toByte())
                            plainResult.onSuccess { restored ->
                                pendingLegacyImportSettings = restored
                                backupStatus = null
                            }.onFailure { err ->
                                backupIsError = true
                                backupStatus = "Geri yükleme başarısız: ${err.localizedMessage ?: "Geçersiz yedek dosyası"}"
                            }
                        }
                    }.onFailure { err ->
                        backupIsError = true
                        backupStatus = "Geri yükleme başarısız: ${err.localizedMessage ?: "Dosya okunamadı"}"
                    }
                }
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
            onlineLookupPermWarning = false
            if (pendingContactsOnlyEnable) {
                updateSettings(settings.copy(contactsOnlyMode = true, allowContacts = true))
            }
            if (pendingOnlineLookupEnable) {
                onlineTestResult = null
                showOnlineConsentDialog = true
            }
        } else {
            if (pendingContactsOnlyEnable) {
                contactsOnlyWarning = true
            }
            if (pendingOnlineLookupEnable) {
                onlineLookupPermWarning = true
            }
        }
        pendingContactsOnlyEnable = false
        pendingOnlineLookupEnable = false
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> {
                    hasRole = roleManager?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
                    hasContactsPerm = hasContactsPermission(context)
                    canUseDeviceAuth = BackupKeyVault.canAuthenticate(context)
                    hasVaultKey = BackupKeyVault.hasStoredPassphrase(context)
                    logs = TrSpamEngine.getBlockedLogs(context)
                    cacheCount = SpamLookupCache.getFreshCount(context)
                }
                Lifecycle.Event.ON_PAUSE -> {
                    // Uygulama arka plana giderken 30 haneli kurtarma kodunu ekrandan gizle
                    recoveryCodeToShow = null
                    passphraseCopied = false
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            clearPendingImport()
            pendingExportPassphrase = null
            recoveryCodeToShow = null
            ioExecutor.shutdown()
        }
    }

    val isShowingSensitiveSecret = showManualExportDialog ||
        recoveryCodeToShow != null ||
        pendingImportBytes != null
    DisposableEffect(isShowingSensitiveSecret) {
        if (isShowingSensitiveSecret) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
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

    val testBrowserLinks = remember(testNumber) {
        OnlineSpamLookup.buildBrowserLookupLinks(testNumber)
    }

    val testCachedEntry = remember(testNumber, cacheCount, settings.onlineLookupEnabled) {
        if (!settings.onlineLookupEnabled || testNumber.isBlank()) {
            null
        } else {
            val normalized = TrSpamEngine.normalizeTrNumber(testNumber)
            if (normalized.isEmpty()) null else SpamLookupCache.getFresh(context, normalized)
        }
    }

    if (showOnlineConsentDialog) {
        AlertDialog(
            onDismissRequest = { showOnlineConsentDialog = false },
            title = { Text("Çevrimiçi Sorgu Gizlilik Onayı") },
            text = {
                Text(
                    text = "Sorgulanan bilinmeyen telefon numarası, seçili sorgu sağlayıcısına Tor (Orbot SOCKS5h) üzerinden iletilir. Gerçek IP adresiniz bu sağlayıcıya gönderilmez, hedef alan adı yerel DNS'e sorulmaz ve rehberinizdeki kişiler asla sorgulanmaz. Bilinmeyen telefon numarasının hiçbir üçüncü partiye iletilmesini istemiyorsanız bu özelliği kapalı (varsayılan) bırakın.",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                Button(onClick = {
                    showOnlineConsentDialog = false
                    onlineLookupPermWarning = false
                    onlineTestResult = null
                    updateSettings(settings.copy(onlineLookupEnabled = true))
                }) {
                    Text("Anladım, Etkinleştir")
                }
            },
            dismissButton = {
                TextButton(onClick = { showOnlineConsentDialog = false }) {
                    Text("İptal")
                }
            }
        )
    }

    val legacySettingsToConfirm = pendingLegacyImportSettings
    if (legacySettingsToConfirm != null) {
        AlertDialog(
            onDismissRequest = { pendingLegacyImportSettings = null },
            title = { Text("Şifresiz Eski Yedek Uyarısı") },
            text = {
                Text(
                    text = "Seçilen dosya eski şifresiz JSON biçimindedir; bütünlüğü ve kaynağı doğrulanamaz. İçe aktarma işlemi çevrimiçi sorgu, beyaz liste, özel regex ve engelleme kurallarınızı değiştirecektir. Yalnızca güvendiğiniz kendi yedeğinizse devam edin.",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                Button(onClick = {
                    val toApply = legacySettingsToConfirm
                    pendingLegacyImportSettings = null
                    applyRestoredSettings(toApply, fromLegacyPlaintext = true)
                }) {
                    Text("Yine de Geri Yükle")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingLegacyImportSettings = null }) {
                    Text("İptal")
                }
            }
        )
    }

    val dialogLookupNumber = browserLookupNumber
    if (dialogLookupNumber != null) {
        val links = remember(dialogLookupNumber) {
            OnlineSpamLookup.buildBrowserLookupLinks(dialogLookupNumber)
        }
        AlertDialog(
            onDismissRequest = { browserLookupNumber = null },
            title = { Text("Tarayıcıda Numara Sorgula") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "$dialogLookupNumber numarasını harici tarayıcınızda açmak için bir kaynak seçin (uygulama içinden ağ isteği gönderilmez):",
                        style = MaterialTheme.typography.bodySmall
                    )
                    links.forEach { link ->
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                browserLookupNumber = null
                                openUrlInBrowser(context, link.url)
                            }
                        ) {
                            Text("${link.source.displayName} ile Ara")
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { browserLookupNumber = null }) {
                    Text("Kapat")
                }
            }
        )
    }

    val currentExportPassphrase = pendingExportPassphrase
    if (showManualExportDialog && currentExportPassphrase != null) {
        AlertDialog(
            onDismissRequest = {
                showManualExportDialog = false
                pendingExportPassphrase = null
                passphraseCopied = false
            },
            title = { Text("30 Haneli Yedek Parolası") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Yedeğiniz PBKDF2-HMAC-SHA256 (250.000 iterasyon) + AES-256-GCM (AAD) ile şifrelenir. Bu 30 haneli parolayı güvenli bir yere kaydedin; kaybolursa yedek açılamaz.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = formatPassphraseTwoLines(currentExportPassphrase),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                    OutlinedButton(onClick = {
                        copySensitiveText(context, "TRSpamShield Parola", currentExportPassphrase)
                        passphraseCopied = true
                    }) {
                        Text(if (passphraseCopied) "Kopyalandı (60 sn sonra silinir)" else "Parolayı Kopyala")
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    showManualExportDialog = false
                    exportBackupLauncher.launch("trspamshield-backup.trsb")
                }) {
                    Text("Dosyayı Kaydet")
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    showManualExportDialog = false
                    pendingExportPassphrase = null
                    passphraseCopied = false
                }) {
                    Text("İptal")
                }
            }
        )
    }

    val visibleRecoveryCode = recoveryCodeToShow
    if (visibleRecoveryCode != null) {
        AlertDialog(
            onDismissRequest = {
                recoveryCodeToShow = null
                passphraseCopied = false
            },
            title = { Text("30 Haneli Kurtarma Kodu") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Bu kod Android Keystore'da biyometrik/PIN korumalı olarak saklanır. Başka bir telefona geçerken veya fabrika sıfırlaması sonrası şifreli yedeğinizi açmak için bu kodu güvenli bir yerde saklayın.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = formatPassphraseTwoLines(visibleRecoveryCode),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                    OutlinedButton(onClick = {
                        copySensitiveText(context, "TRSpamShield Kurtarma Kodu", visibleRecoveryCode)
                        passphraseCopied = true
                    }) {
                        Text(if (passphraseCopied) "Kopyalandı (60 sn sonra silinir)" else "Kodu Kopyala")
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    recoveryCodeToShow = null
                    passphraseCopied = false
                }) {
                    Text("Kapat")
                }
            }
        )
    }

    if (pendingImportBytes != null) {
        AlertDialog(
            onDismissRequest = {
                if (!isBackupBusy) clearPendingImport()
            },
            title = { Text("Şifreli Yedeği Aç") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = restoreDialogHint
                            ?: "Yedeği oluştururken aldığınız 30 haneli kurtarma kodunu girin (boşluklar yok sayılır).",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = restorePassphrase,
                        onValueChange = {
                            restorePassphrase = it
                            restoreDialogError = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("12345 67890 12345 67890 12345 67890") },
                        isError = restoreDialogError != null,
                        supportingText = restoreDialogError?.let { msg -> { Text(msg) } },
                        enabled = !isBackupBusy
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = !isBackupBusy,
                    onClick = {
                        val candidate = restorePassphrase
                        if (!SettingsBackup.isValidPassphrase(candidate)) {
                            restoreDialogError = "Parola tam olarak 30 rakamdan oluşmalıdır"
                            return@Button
                        }
                        val dataCopy = pendingImportBytes?.copyOf() ?: return@Button
                        isBackupBusy = true
                        restoreDialogError = null
                        ioExecutor.execute {
                            val decrypted = SettingsBackup.decryptBackup(dataCopy, candidate)
                            Arrays.fill(dataCopy, 0.toByte())
                            mainExecutor.execute {
                                isBackupBusy = false
                                decrypted.onSuccess { restored ->
                                    clearPendingImport()
                                    applyRestoredSettings(restored)
                                }.onFailure { err ->
                                    restoreDialogError = err.localizedMessage ?: "Parola hatalı veya dosya bozuk"
                                }
                            }
                        }
                    }
                ) {
                    Text(if (isBackupBusy) "Açılıyor..." else "Geri Yükle")
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !isBackupBusy,
                    onClick = { clearPendingImport() }
                ) {
                    Text("İptal")
                }
            }
        )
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
                val effectiveOnlineActive = settings.onlineLookupEnabled && hasContactsPerm
                Text(
                    text = if (effectiveOnlineActive) {
                        "Yerel filtreler önceliklidir. Yalnızca rehber dışı bilinmeyen numaralar için çevrimiçi yedek sorgu aktif."
                    } else {
                        "Çevrimdışı mod aktif. Çevrimiçi yedek sorgu kapalı veya askıda iken hiçbir ağ isteği yapılmaz."
                    },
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
                                    pendingOnlineLookupEnable = false
                                    contactsPermissionLauncher.launch(Manifest.permission.READ_CONTACTS)
                                }) {
                                    Text("Rehber İzni Ver")
                                }
                            }
                        }
                    }
                }
            }

            if ((settings.allowContacts || settings.contactsOnlyMode || settings.onlineLookupEnabled) && !hasContactsPerm) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer
                        )
                    ) {
                        val warningMessage = when {
                            settings.contactsOnlyMode && settings.onlineLookupEnabled ->
                                "Uyarı: Rehber izni verilmediği için Sadece Rehber Modu ve Çevrimiçi Yedek Sorgu, kayıtlı kişilerinizi korumak amacıyla geçici olarak devre dışıdır."
                            settings.contactsOnlyMode ->
                                "Uyarı: Rehber izni verilmediği için Sadece Rehber Modu güvenlik amacıyla geçici olarak devre dışıdır."
                            settings.onlineLookupEnabled ->
                                "Uyarı: Rehber izni verilmediği için Çevrimiçi Yedek Sorgu, kayıtlı kişilerinizi dış servislere göndermemek amacıyla geçici olarak devre dışıdır."
                            else ->
                                "Uyarı: Rehber izni verilmeden kayıtlı kişileriniz tanınamaz."
                        }
                        Text(
                            text = warningMessage,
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
                    "VoIP / Bayi Blokları (0212 9xx/70x, 0216 2xx/8xx/9xx, 0312 5xx/9xx — geniş kapsamlı)",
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
                        pendingOnlineLookupEnable = false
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
                Text("Çevrimiçi Yedek Sorgu (İsteğe Bağlı / Opt-in)", fontWeight = FontWeight.Bold)
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ToggleRow(
                            label = "Bilinmeyen Numaralarda Çevrimiçi Sorgu (Tor / Orbot)",
                            checked = settings.onlineLookupEnabled
                        ) { enabled ->
                            if (enabled) {
                                if (!hasContactsPerm) {
                                    pendingContactsOnlyEnable = false
                                    pendingOnlineLookupEnable = true
                                    contactsPermissionLauncher.launch(Manifest.permission.READ_CONTACTS)
                                } else {
                                    showOnlineConsentDialog = true
                                }
                            } else {
                                onlineLookupPermWarning = false
                                onlineTestResult = null
                                updateSettings(settings.copy(onlineLookupEnabled = false))
                            }
                        }
                        if (onlineLookupPermWarning) {
                            Text(
                                text = "Çevrimiçi yedek sorgu, rehberinizdeki kişilerin dış servislere gönderilmemesini garanti etmek için Rehber İzni gerektirir.",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text(
                            text = if (settings.onlineLookupEnabled && hasContactsPerm) {
                                "Aktif (Tor / Orbot SOCKS5h): Önce Beyaz Liste, Rehber, yerel kurallar ve yerel önbellek kontrol edilir. Eşleşmeyen bilinmeyen TR numaraları sırayla (1. NoSorgulama, 2. KiminTelefonu, 3. Şikayetvar; en fazla 3,8 sn) yalnızca SOCKS5h tüneliyle sorgulanır; spam bulunduğunda durulur."
                            } else {
                                "Kapalı / Askıda (Varsayılan — %100 Çevrimdışı): Hiçbir ağ isteği yapılmaz, sorgulanan numaralar üçüncü partilere iletilmez. İstediğiniz numarayı aşağıdan tarayıcı kısayollarıyla (NoSorgulama, KiminTelefonu, Şikayetvar, Truecaller) tek dokunuşta açabilirsiniz."
                            },
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (settings.onlineLookupEnabled) {
                            HorizontalDivider()
                            ToggleRow("1. NoSorgulama.com", settings.useNoSorgulama) {
                                updateSettings(settings.copy(useNoSorgulama = it))
                            }
                            ToggleRow("2. KiminTelefonu.com", settings.useKiminTelefonu) {
                                updateSettings(settings.copy(useKiminTelefonu = it))
                            }
                            ToggleRow("3. Şikayetvar.com", settings.useSikayetvar) {
                                updateSettings(settings.copy(useSikayetvar = it))
                            }
                            if (!settings.useNoSorgulama && !settings.useKiminTelefonu && !settings.useSikayetvar) {
                                Text(
                                    text = "Uyarı: En az bir çevrimiçi kaynak seçmelisiniz.",
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                            Text(
                                text = "Not: Truecaller herkese açık ücretsiz bir sorgu API'si sunmadığı için yalnızca tarayıcı kısayolu ile desteklenir.",
                                style = MaterialTheme.typography.bodySmall
                            )
                            HorizontalDivider()
                            Text(
                                text = "Minimum Ağ İzi & Tor İzolasyonu (Doğrudan Bağlantı Yok)",
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = "TRSpamShield, Tor üzerinden yapılan sorgularda uygulama adı/sürümü, cihaz kimliği, kalıcı tanımlayıcı, çerez, Referer, Origin veya Accept-Language göndermez. Her sorguda ayrı Tor akış/devre izolasyonu (IsolateSOCKSAuth, RFC 1929 zorunlu) kullanılır, hedef alan adı yerel DNS'e sorulmaz ve TLS oturum yeniden kullanımını önlemek için her sorgu sonrası oturum geçersiz kılınır. Orbot kapalıysa doğrudan bağlantıya ASLA düşülmez. Sorgulanan telefon numarası seçilen sorgu hizmetine iletilir.",
                                style = MaterialTheme.typography.bodySmall
                            )
                            ToggleRow(
                                label = "Gelişmiş: Özel SOCKS5h Proxy Kullan (Kapalıysa Orbot 127.0.0.1:9050)",
                                checked = settings.onlineProxyMode == OnlineProxyMode.CUSTOM_SOCKS5
                            ) { useCustom ->
                                proxyInputError = null
                                proxyTestStatus = null
                                onlineTestResult = null
                                updateSettings(
                                    settings.copy(
                                        onlineProxyMode = if (useCustom) {
                                            OnlineProxyMode.CUSTOM_SOCKS5
                                        } else {
                                            OnlineProxyMode.ORBOT_SOCKS5
                                        }
                                    )
                                )
                            }
                            if (settings.onlineProxyMode == OnlineProxyMode.CUSTOM_SOCKS5) {
                                Text(
                                    text = "Uyarı: Özel bir SOCKS5h proxy kullandığınızda proxy sunucusunun operatörü bağlantı üst verilerinizi (IP adresiniz ve hedef alan adı) görebilir. Yalnızca güvendiğiniz kendi proxy'nizi kullanın.",
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.Top
                                ) {
                                    OutlinedTextField(
                                        value = proxyHostInput,
                                        onValueChange = {
                                            proxyHostInput = it
                                            proxyInputError = null
                                        },
                                        modifier = Modifier.weight(2f),
                                        label = { Text("Proxy Host") },
                                        placeholder = { Text("127.0.0.1") },
                                        singleLine = true,
                                        isError = proxyInputError != null
                                    )
                                    OutlinedTextField(
                                        value = proxyPortInput,
                                        onValueChange = {
                                            proxyPortInput = it.filter { ch -> ch in '0'..'9' }.take(5)
                                            proxyInputError = null
                                        },
                                        modifier = Modifier.weight(1f),
                                        label = { Text("Port") },
                                        placeholder = { Text("9050") },
                                        singleLine = true,
                                        isError = proxyInputError != null
                                    )
                                }
                                proxyInputError?.let { err ->
                                    Text(
                                        text = err,
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                }
                                OutlinedButton(onClick = {
                                    val trimmedHost = proxyHostInput.trim()
                                    val parsedPort = proxyPortInput.toIntOrNull()
                                    when {
                                        !ProxyTunnel.isValidProxyHost(trimmedHost) ->
                                            proxyInputError = "Geçerli bir IP adresi veya alan adı girin (örn. 127.0.0.1)"
                                        parsedPort == null || !ProxyTunnel.isValidProxyPort(parsedPort) ->
                                            proxyInputError = "Port 1 ile 65535 arasında olmalıdır"
                                        else -> {
                                            proxyInputError = null
                                            proxyTestStatus = null
                                            updateSettings(
                                                settings.copy(
                                                    customProxyHost = trimmedHost,
                                                    customProxyPort = parsedPort
                                                )
                                            )
                                            proxyTestIsError = false
                                            proxyTestStatus = "Özel SOCKS5h proxy kaydedildi ($trimmedHost:$parsedPort)."
                                        }
                                    }
                                }) {
                                    Text("Proxy Ayarını Kaydet")
                                }
                            }
                            OutlinedButton(
                                enabled = !isProxyTestBusy,
                                onClick = {
                                    val endpoint = ProxyTunnel.resolveEndpoint(settings)
                                    if (endpoint == null) {
                                        proxyTestIsError = true
                                        proxyTestStatus = "Geçerli bir SOCKS5h proxy adresi ve portu kaydedin."
                                        return@OutlinedButton
                                    }
                                    isProxyTestBusy = true
                                    proxyTestIsError = false
                                    proxyTestStatus = "Orbot / SOCKS5h bağlantısı test ediliyor..."
                                    ioExecutor.execute {
                                        val result = ProxyTunnel.testProxyReachability(endpoint)
                                        mainExecutor.execute {
                                            isProxyTestBusy = false
                                            proxyTestIsError = result.isFailure
                                            proxyTestStatus = result.getOrElse { err ->
                                                "Orbot / Proxy erişilemedi (${endpoint.host}:${endpoint.port}): ${err.localizedMessage ?: "Bağlantı reddedildi"}"
                                            }
                                        }
                                    }
                                }
                            ) {
                                Text(if (isProxyTestBusy) "Test Ediliyor..." else "Orbot / Proxy Bağlantısını Test Et")
                            }
                            proxyTestStatus?.let { msg ->
                                Text(
                                    text = msg,
                                    color = if (proxyTestIsError) {
                                        MaterialTheme.colorScheme.error
                                    } else {
                                        MaterialTheme.colorScheme.primary
                                    },
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                        HorizontalDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Yerel sorgu önbelleği: $cacheCount numara (7 gün spam / 24 sa temiz)",
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f)
                            )
                            if (cacheCount > 0) {
                                TextButton(onClick = {
                                    SpamLookupCache.clear(context)
                                    cacheCount = 0
                                }) {
                                    Text("Temizle")
                                }
                            }
                        }
                    }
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
                                settings.customRegexList.size >= TrSpamEngine.MAX_CUSTOM_REGEX_COUNT ->
                                    regexError = "En fazla ${TrSpamEngine.MAX_CUSTOM_REGEX_COUNT} kural eklenebilir"
                                trimmed.length > TrSpamEngine.MAX_REGEX_LENGTH ->
                                    regexError = "Kural en fazla ${TrSpamEngine.MAX_REGEX_LENGTH} karakter olabilir"
                                !TrSpamEngine.isValidRegex(trimmed) ->
                                    regexError = "Geçersiz veya güvenli olmayan regex ifadesi"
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
                            when {
                                settings.whitelist.size >= TrSpamEngine.MAX_WHITELIST_COUNT ->
                                    whitelistError = "En fazla ${TrSpamEngine.MAX_WHITELIST_COUNT} numara eklenebilir"
                                trimmed.length > TrSpamEngine.MAX_WHITELIST_ENTRY_LENGTH ||
                                    TrSpamEngine.normalizeTrNumber(trimmed).isEmpty() ->
                                    whitelistError = "Geçerli bir telefon numarası girin"
                                else -> {
                                    val normalized = TrSpamEngine.normalizeTrNumber(trimmed)
                                    if (normalized.isNotEmpty()) {
                                        SpamLookupCache.remove(context, normalized)
                                        cacheCount = SpamLookupCache.getFreshCount(context)
                                    }
                                    updateSettings(settings.copy(whitelist = settings.whitelist + trimmed))
                                    newWhitelist = ""
                                    whitelistError = null
                                }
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
                    onValueChange = {
                        testNumber = it
                        onlineTestResult = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("0850 222 12 22 veya +44 20 7946 0958") },
                    singleLine = true
                )
                testDecision?.let { decision ->
                    Text(
                        text = if (decision.shouldBlock) {
                            "Yerel Sonuç: Engellenir — ${decision.reason}"
                        } else {
                            "Yerel Sonuç: İzin Verilir — ${decision.reason}"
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
                testCachedEntry?.let { cached ->
                    Text(
                        text = if (cached.isSpam) {
                            "Önbellek Sonucu: Engellenir — ${cached.reason}"
                        } else {
                            "Önbellek Sonucu: Temiz"
                        },
                        color = if (cached.isSpam) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.primary
                        },
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
                val canRunOnlineTest = settings.onlineLookupEnabled &&
                    hasContactsPerm &&
                    (settings.useNoSorgulama || settings.useKiminTelefonu || settings.useSikayetvar) &&
                    OnlineSpamLookup.formatTrQueryNumber(testNumber) != null
                if (canRunOnlineTest) {
                    OutlinedButton(
                        enabled = !isOnlineTestBusy,
                        modifier = Modifier.padding(top = 6.dp),
                        onClick = {
                            val numberSnapshot = testNumber
                            val settingsSnapshot = settings
                            val normalized = TrSpamEngine.normalizeTrNumber(numberSnapshot)
                            isOnlineTestBusy = true
                            onlineTestResult = null
                            ioExecutor.execute {
                                val result = OnlineSpamLookup.lookup(
                                    rawNumber = numberSnapshot,
                                    settings = settingsSnapshot,
                                    totalTimeoutMs = OnlineSpamLookup.MANUAL_TEST_TIMEOUT_MS,
                                    stopOnSpam = false
                                )
                                if (normalized.isNotEmpty() && (result.isSpam || result.hasConclusiveSource)) {
                                    SpamLookupCache.put(
                                        context = context,
                                        normalizedNumber = normalized,
                                        isSpam = result.isSpam,
                                        reason = result.reason
                                    )
                                }
                                val updatedCount = SpamLookupCache.getFreshCount(context)
                                mainExecutor.execute {
                                    isOnlineTestBusy = false
                                    cacheCount = updatedCount
                                    if (testNumber == numberSnapshot && settings.onlineLookupEnabled) {
                                        onlineTestResult = result
                                    }
                                }
                            }
                        }
                    ) {
                        Text(if (isOnlineTestBusy) "Çevrimiçi Sorgulanıyor..." else "Çevrimiçi Sorgula")
                    }
                }
                onlineTestResult?.let { result ->
                    Column(
                        modifier = Modifier.padding(top = 4.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = if (result.isSpam) {
                                "Çevrimiçi Sonuç: Engellenir — ${result.reason}"
                            } else {
                                "Çevrimiçi Sonuç: İzin Verilir — ${result.reason}"
                            },
                            color = if (result.isSpam) {
                                MaterialTheme.colorScheme.error
                            } else {
                                MaterialTheme.colorScheme.primary
                            },
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium
                        )
                        result.sourceResults.forEach { src ->
                            Text(
                                text = "• ${src.detail}",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
                if (testBrowserLinks.isNotEmpty()) {
                    Text(
                        text = "Tarayıcıda Tek Dokunuşla Ara (Çevrimdışı Çalışır):",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = 6.dp)
                    )
                    testBrowserLinks.chunked(2).forEach { rowLinks ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 4.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            rowLinks.forEach { link ->
                                OutlinedButton(
                                    modifier = Modifier.weight(1f),
                                    onClick = { openUrlInBrowser(context, link.url) }
                                ) {
                                    Text(link.source.displayName)
                                }
                            }
                        }
                    }
                }
            }

            item {
                Text("Şifreli Yedekleme ve Geri Yükleme", fontWeight = FontWeight.Bold)
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val effectiveBiometric = canUseDeviceAuth && useBiometricBackup
                        if (canUseDeviceAuth) {
                            ToggleRow(
                                label = "Biyometrik / Cihaz PIN'i Kullan (Kapalıysa 30 haneli AES parolası)",
                                checked = useBiometricBackup
                            ) { enabled ->
                                useBiometricBackup = enabled
                                BackupKeyVault.setBiometricBackupEnabled(context, enabled)
                            }
                        }
                        Text(
                            text = if (effectiveBiometric) {
                                "Mod: Biyometrik / Cihaz PIN'i + AES-256-GCM (.trsb). Anahtar Android Keystore'da saklanır; bulut yedekleme kapalıdır ve arama kayıtları cihazda kalır."
                            } else {
                                "Mod: 30 Haneli Parola + AES-256-GCM (.trsb). Her yedekte 30 haneli parola gösterilir; bulut yedekleme kapalıdır ve arama kayıtları cihazda kalır."
                            },
                            style = MaterialTheme.typography.bodySmall
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                enabled = !isBackupBusy,
                                onClick = {
                                    if (effectiveBiometric) {
                                        BackupKeyVault.authenticate(
                                            activity = activity,
                                            title = "Yedeği Şifrele",
                                            subtitle = "Parmak izi veya cihaz PIN'i ile doğrulayın",
                                            onSuccess = {
                                                val keyResult = BackupKeyVault.getOrCreatePassphrase(context)
                                                keyResult.onSuccess { passphrase ->
                                                    hasVaultKey = true
                                                    pendingExportPassphrase = passphrase
                                                    exportBackupLauncher.launch("trspamshield-backup.trsb")
                                                }.onFailure { err ->
                                                    backupIsError = true
                                                    backupStatus = "Anahtar kasası hatası: ${err.localizedMessage ?: "Bilinmeyen hata"}"
                                                }
                                            },
                                            onError = { msg ->
                                                backupIsError = true
                                                backupStatus = "Doğrulama başarısız: $msg"
                                            }
                                        )
                                    } else {
                                        pendingExportPassphrase = SettingsBackup.generatePassphrase()
                                        passphraseCopied = false
                                        showManualExportDialog = true
                                    }
                                }
                            ) {
                                Text("Şifreli Yedekle")
                            }
                            OutlinedButton(
                                enabled = !isBackupBusy,
                                onClick = {
                                    importBackupLauncher.launch(arrayOf("*/*"))
                                }
                            ) {
                                Text("Geri Yükle")
                            }
                        }
                        if (effectiveBiometric && hasVaultKey) {
                            TextButton(
                                enabled = !isBackupBusy,
                                onClick = {
                                    BackupKeyVault.authenticate(
                                        activity = activity,
                                        title = "Kurtarma Kodunu Göster",
                                        subtitle = "Yeni cihaz aktarımı için 30 haneli kodu görüntüleyin",
                                        onSuccess = {
                                            BackupKeyVault.loadPassphrase(context).onSuccess { code ->
                                                passphraseCopied = false
                                                recoveryCodeToShow = code
                                            }.onFailure { err ->
                                                backupIsError = true
                                                backupStatus = "Kurtarma kodu okunamadı: ${err.localizedMessage ?: "Bilinmeyen hata"}"
                                            }
                                        },
                                        onError = { msg ->
                                            backupIsError = true
                                            backupStatus = "Doğrulama başarısız: $msg"
                                        }
                                    )
                                }
                            ) {
                                Text("30 Haneli Kurtarma Kodunu Göster")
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
                    val canLookupInBrowser = entry != null &&
                        entry.number != "Gizli Numara" &&
                        OnlineSpamLookup.buildBrowserLookupLinks(entry.number).isNotEmpty()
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
                        if (canLookupInBrowser && entry != null) {
                            TextButton(onClick = {
                                browserLookupNumber = entry.number
                            }) {
                                Text("Sorgula")
                            }
                        }
                        if (canWhitelist && entry != null) {
                            TextButton(onClick = {
                                val normalized = TrSpamEngine.normalizeTrNumber(entry.number)
                                if (normalized.isNotEmpty()) {
                                    SpamLookupCache.remove(context, normalized)
                                    cacheCount = SpamLookupCache.getFreshCount(context)
                                }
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
