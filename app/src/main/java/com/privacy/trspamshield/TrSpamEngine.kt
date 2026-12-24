package com.privacy.trspamshield

import android.content.Context
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class FilterSettings(
    val blockAllOperators: Boolean = true,      // Türk Telekom, Turkcell, Vodafone
    val blockTvAndIsp: Boolean = true,          // Digiturk, D-Smart, Superonline, Millenicom, Kablonet, TurkNet
    val block0850: Boolean = true,              // Tüm 0850 hatları
    val block444: Boolean = true,               // Tüm 444 hatları
    val block0800And0900: Boolean = true,       // Tüm 0800 / 0900 hatları
    val blockVoipCallCenters: Boolean = false,  // Geniş sabit/VoIP blokları (yanlış engelleme riskine karşı varsayılan kapalı)
    val blockHidden: Boolean = true,            // Gizli numaralar
    val blockForeign: Boolean = false,          // +90 dışı yabancı ülke aramaları
    val contactsOnlyMode: Boolean = false,      // Sadece rehber + beyaz liste (Nükleer Mod)
    val allowContacts: Boolean = true,          // Rehberde kayıtlı kişilere her zaman izin ver
    val onlineLookupEnabled: Boolean = false,   // Bilinmeyen numaralar için isteğe bağlı (opt-in) çevrimiçi sorgu
    val useNoSorgulama: Boolean = true,         // Çevrimiçi kaynak: nosorgulama.com
    val useKiminTelefonu: Boolean = true,       // Çevrimiçi kaynak: kimintelefonu.com
    val useSikayetvar: Boolean = true,          // Çevrimiçi kaynak: sikayetvar.com
    val onlineProxyMode: OnlineProxyMode = OnlineProxyMode.ORBOT_SOCKS5, // Varsayılan: Orbot/Tor SOCKS5h (fail-closed, gerçek IP sızmaz)
    val customProxyHost: String = ProxyTunnel.ORBOT_HOST,
    val customProxyPort: Int = ProxyTunnel.ORBOT_SOCKS5_PORT,
    val customRegexList: Set<String> = emptySet(),
    val whitelist: Set<String> = emptySet()
)

data class Decision(
    val shouldBlock: Boolean,
    val reason: String,
    val isDefinitive: Boolean = true
)

data class BlockedLogEntry(
    val timestamp: String,
    val number: String,
    val reason: String,
    val rawLine: String
)

object TrSpamEngine {
    const val MAX_REGEX_LENGTH = 128
    const val MAX_CUSTOM_REGEX_COUNT = 200
    const val MAX_WHITELIST_COUNT = 1000
    const val MAX_WHITELIST_ENTRY_LENGTH = 32

    private const val PREFS_NAME = "tr_spam_shield_prefs"
    private const val LOGS_PREFS_NAME = "tr_spam_shield_logs"
    private const val KEY_BLOCK_LOG = "block_log"
    private const val MAX_EVALUATED_RAW_LENGTH = 64
    private const val MAX_LOG_FIELD_LENGTH = 120
    private const val MAX_REGEX_QUANTIFIER = 32

    private val logLock = Any()
    private val HIDDEN_NUMBER_TOKENS = setOf("private", "unknown", "anonymous", "restricted")
    private val BOUNDED_QUANTIFIER_PATTERN = Regex("\\{(\\d+)(?:,(\\d*))?\\}")
    private val BACKREFERENCE_PATTERN = Regex("\\\\(?:[1-9]|k<)")
    private val LOOKAROUND_PATTERN = Regex("\\(\\?(?:=|!|<=|<!)")

    // 1. Türk Telekom, Turkcell, Vodafone (Mobil & Sabit & Kampanya Hatları)
    private val OPERATOR_PATTERNS = listOf(
        // Türk Telekom / TTNET / Tivibu
        Regex("^4441444$"),
        Regex("^4445444$"),
        Regex("^4440375$"),
        Regex("^4441500$"),
        Regex("^4444564$"),
        Regex("^4448678$"),
        Regex("^4446891$"),
        Regex("^3124441444$"),
        Regex("^55555515\\d{2}$"),   // 0555 555 15 00 / 15 50 / 15 55 vb.
        Regex("^5551500500$"),
        Regex("^8003141516$"),
        Regex("^500$"),

        // Turkcell & Superonline
        Regex("^532$"),
        Regex("^532532\\d{4}$"),     // 0532 532 00 00 ve tüm kampanya dış arama serisi
        Regex("^532755\\d{4}$"),     // Turkcell kurumsal/kampanya bloğu
        Regex("^532757\\d{4}$"),
        Regex("^8502221222$"),       // Superonline
        Regex("^8502220532$"),

        // Vodafone & Vodafone Net
        Regex("^542$"),
        Regex("^542542\\d{4}$"),     // 0542 542 00 00 / 00 54 / 00 04 vb. tüm dış arama serisi
        Regex("^5422254222$"),
        Regex("^2129420542$"),
        Regex("^850542\\d{4}$"),
        Regex("^850549\\d{4}$")
    )

    // 2. TV Platformları & İnternet Sağlayıcıları (Digiturk, D-Smart, Millenicom, Kablonet, TurkNet)
    private val TV_AND_ISP_PATTERNS = listOf(
        // Digiturk / beIN
        Regex("^212473\\d{4}$"),     // 0212 473 73 73 ve tüm 473 serisi
        Regex("^8508507373$"),
        Regex("^8502557373$"),

        // D-Smart
        Regex("^8502660266$"),
        Regex("^8505330533$"),
        Regex("^212478\\d{4}$"),

        // Millenicom
        Regex("^4440377$"),
        Regex("^850333\\d{4}$"),
        Regex("^212982\\d{4}$"),
        Regex("^212709\\d{4}$"),

        // Türksat Kablonet
        Regex("^4440126$"),
        Regex("^8508066009$"),
        Regex("^8508880126$"),

        // TurkNet
        Regex("^850288\\d{4}$")
    )

    // 3. Genel Pazarlama ve Çağrı Merkezi Önekleri
    private val PREFIX_0850 = Regex("^850\\d{7}$")
    private val PREFIX_444 = Regex("^444\\d{4}$")
    private val PREFIX_0800_0900 = Regex("^(800|900)\\d{7}$")

    // Bayi, taahhüt, Digiturk/İnternet satış ve anket çağrı merkezlerinin kullandığı VoIP sabit hat blokları
    private val VOIP_CALL_CENTER_PATTERNS = listOf(
        Regex("^2129\\d{6}$"),       // 0212 9xx xx xx (İstanbul Avrupa VoIP / Bayi)
        Regex("^21270\\d{5}$"),      // 0212 70x xx xx
        Regex("^2162\\d{6}$"),       // 0216 2xx xx xx (İstanbul Anadolu VoIP / Bayi)
        Regex("^2168\\d{6}$"),       // 0216 8xx xx xx (İstanbul Anadolu STH / VoIP)
        Regex("^2169\\d{6}$"),       // 0216 9xx xx xx
        Regex("^3125\\d{6}$"),       // 0312 5xx xx xx (Ankara VoIP / Çağrı Merkezi)
        Regex("^3129\\d{6}$")        // 0312 9xx xx xx
    )

    fun isValidRegex(pattern: String): Boolean {
        if (pattern.isBlank() || pattern.length > MAX_REGEX_LENGTH) return false
        if (pattern.any { it == '\n' || it == '\r' || it == '\u0000' }) return false
        if (BACKREFERENCE_PATTERN.containsMatchIn(pattern)) return false
        if (LOOKAROUND_PATTERN.containsMatchIn(pattern)) return false
        if (hasNestedQuantifierOrAlternation(pattern)) return false
        for (match in BOUNDED_QUANTIFIER_PATTERN.findAll(pattern)) {
            val min = match.groupValues[1].toIntOrNull() ?: return false
            val maxStr = match.groupValues[2]
            val max = if (maxStr.isEmpty()) min else (maxStr.toIntOrNull() ?: return false)
            if (min > MAX_REGEX_QUANTIFIER || max > MAX_REGEX_QUANTIFIER || min > max) return false
        }
        return runCatching { Regex(pattern) }.isSuccess
    }

    /**
     * Çok katmanlı parantez gruplarında (örn. `((\d)+)+x`, `((a|b)+)*`)
     * felaket boyutlu geri izlemeyi (ReDoS) doğrusal zamanda tespit eder.
     */
    private fun hasNestedQuantifierOrAlternation(pattern: String): Boolean {
        // Stack elemanları: her açık '(' grubu için içinde niceleyici veya '|' bulunup bulunmadığı
        val groupHasRisk = ArrayDeque<Boolean>()
        var inCharClass = false
        var i = 0
        while (i < pattern.length) {
            val ch = pattern[i]
            if (ch == '\\') {
                i += 2
                continue
            }
            if (inCharClass) {
                if (ch == ']') inCharClass = false
                i++
                continue
            }
            when (ch) {
                '[' -> inCharClass = true
                '(' -> groupHasRisk.addLast(false)
                ')' -> {
                    val innerRisk = if (groupHasRisk.isNotEmpty()) groupHasRisk.removeLast() else false
                    var next = i + 1
                    while (next < pattern.length && pattern[next].isWhitespace()) next++
                    val isQuantified = next < pattern.length &&
                        (pattern[next] == '+' || pattern[next] == '*' || pattern[next] == '{')
                    if (isQuantified && innerRisk) {
                        return true
                    }
                    // Alt gruptaki risk (veya alt grubun kendisinin niceleyici alması) üst gruba yayılır
                    if (groupHasRisk.isNotEmpty() && (innerRisk || isQuantified)) {
                        groupHasRisk[groupHasRisk.lastIndex] = true
                    }
                }
                '+', '*', '{', '|' -> {
                    if (groupHasRisk.isNotEmpty()) {
                        groupHasRisk[groupHasRisk.lastIndex] = true
                    }
                }
            }
            i++
        }
        return false
    }

    fun isForeignNumber(raw: String): Boolean {
        val cleaned = raw.replace(Regex("[\\s\\-().]"), "")
        if (cleaned.startsWith("+")) return !cleaned.startsWith("+90")
        if (cleaned.startsWith("00")) return !cleaned.startsWith("0090")
        return false
    }

    fun normalizeTrNumber(raw: String): String {
        val compact = raw.replace(Regex("[\\s\\-().]"), "")
        val hasPlus90 = compact.startsWith("+90")
        var digits = compact.replace(Regex("[^0-9]"), "")

        if (hasPlus90 && digits.startsWith("90")) {
            digits = digits.removePrefix("90")
        } else if (digits.startsWith("0090") && digits.length >= 7) {
            digits = digits.removePrefix("0090")
        } else if (
            digits.startsWith("90") &&
            (
                digits.length == 12 ||
                    (digits.length == 13 && digits.startsWith("900")) ||
                    (digits.length == 9 && digits.startsWith("90444"))
                )
        ) {
            digits = digits.removePrefix("90")
        }

        if (digits.startsWith("0") && (digits.length == 11 || digits.length == 8)) {
            digits = digits.removePrefix("0")
        }
        return digits
    }

    fun resolveEffectiveSettings(
        settings: FilterSettings,
        hasContactsPermission: Boolean
    ): FilterSettings {
        if (hasContactsPermission) return settings
        // Rehber izni yoksa:
        // - Sadece Rehber Modu kayıtlı kişileri yanlışlıkla engellemesin diye devre dışı bırakılır.
        // - Çevrimiçi Yedek Sorgu, kayıtlı kişilerin dış servislere sızmasını önlemek için devre dışı bırakılır.
        return settings.copy(
            contactsOnlyMode = false,
            onlineLookupEnabled = false
        )
    }

    fun evaluate(
        rawNumber: String?,
        isContact: Boolean,
        settings: FilterSettings,
        isHiddenPresentation: Boolean = false
    ): Decision {
        val trimmedRaw = rawNumber?.trim()?.take(MAX_EVALUATED_RAW_LENGTH).orEmpty()
        val normalized = normalizeTrNumber(trimmedRaw)
        val isHidden = isHiddenPresentation ||
            trimmedRaw.isEmpty() ||
            trimmedRaw.lowercase(Locale.ROOT) in HIDDEN_NUMBER_TOKENS ||
            normalized.isEmpty()

        if (isHidden) {
            return if (settings.blockHidden || settings.contactsOnlyMode) {
                Decision(true, "Gizli Numara")
            } else {
                Decision(false, "İzin Verildi (Gizli)")
            }
        }

        // 1. Beyaz liste her zaman en yüksek önceliğe sahiptir
        val normalizedWhitelist = settings.whitelist
            .map { normalizeTrNumber(it) }
            .filter { it.isNotEmpty() }
            .toSet()
        if (normalized in normalizedWhitelist) {
            return Decision(false, "Beyaz Liste")
        }

        // 2. Rehber koruması (Sadece Rehber Modu etkinken de rehberdeki kişilere izin verilir)
        if ((settings.allowContacts || settings.contactsOnlyMode) && isContact) {
            return Decision(false, "Rehberde Kayıtlı")
        }

        // 3. Sadece Rehber Modu (Nükleer Mod)
        if (settings.contactsOnlyMode) {
            return Decision(true, "Sadece Rehber Modu (Kayıtsız Numara)")
        }

        // 4. Yurt dışı (+90 dışı) aramalar
        if (isForeignNumber(trimmedRaw)) {
            if (settings.blockForeign) {
                return Decision(true, "Yabancı Ülke Numarası")
            }
            // Yabancı numaralara Türkiye önek/blok kuralları uygulanmaz; yalnızca özel kurallar kontrol edilir
            val foreignRegexDecision = evaluateCustomRegex(trimmedRaw, normalized, settings.customRegexList)
            return if (foreignRegexDecision.shouldBlock) {
                foreignRegexDecision
            } else {
                Decision(false, "Temiz", isDefinitive = true)
            }
        }

        // 5. Tüm GSM Operatörleri (Türk Telekom, Turkcell, Vodafone)
        if (settings.blockAllOperators && OPERATOR_PATTERNS.any { it.matches(normalized) }) {
            return Decision(true, "Operatör Pazarlama / Çağrı Merkezi")
        }

        // 6. TV & İnternet Sağlayıcıları (Digiturk, D-Smart, Millenicom, Kablonet, TurkNet)
        if (settings.blockTvAndIsp && TV_AND_ISP_PATTERNS.any { it.matches(normalized) }) {
            return Decision(true, "TV / İnternet Sağlayıcı Pazarlama")
        }

        // 7. Tüm 0850 hatları
        if (settings.block0850 && PREFIX_0850.matches(normalized)) {
            return Decision(true, "0850 Çağrı Merkezi / Pazarlama")
        }

        // 8. Tüm 444 hatları
        if (settings.block444 && PREFIX_444.matches(normalized)) {
            return Decision(true, "444 Kurumsal Çağrı Merkezi")
        }

        // 9. Tüm 0800 / 0900 hatları
        if (settings.block0800And0900 && PREFIX_0800_0900.matches(normalized)) {
            return Decision(true, "0800 / 0900 Servis Hattı")
        }

        // 10. Bayi / VoIP Sabit Hat Çağrı Merkezi Blokları
        if (settings.blockVoipCallCenters && VOIP_CALL_CENTER_PATTERNS.any { it.matches(normalized) }) {
            return Decision(true, "VoIP / Bayi Çağrı Merkezi Bloğu")
        }

        // 11. Kullanıcının eklediği özel Regex kuralları
        return evaluateCustomRegex(trimmedRaw, normalized, settings.customRegexList)
    }

    private fun evaluateCustomRegex(
        rawNumber: String,
        normalized: String,
        customRegexList: Set<String>
    ): Decision {
        val zeroPrefixed = if (normalized.length == 10 || normalized.length == 7) {
            "0$normalized"
        } else {
            normalized
        }
        val safeRaw = rawNumber.take(MAX_EVALUATED_RAW_LENGTH)
        for (pattern in customRegexList.take(MAX_CUSTOM_REGEX_COUNT)) {
            if (!isValidRegex(pattern)) continue
            val regex = runCatching { Regex(pattern) }.getOrNull() ?: continue
            if (
                regex.containsMatchIn(normalized) ||
                regex.containsMatchIn(zeroPrefixed) ||
                regex.containsMatchIn(safeRaw)
            ) {
                return Decision(true, "Özel Kural: $pattern")
            }
        }
        return Decision(false, "Temiz", isDefinitive = false)
    }

    fun sanitizeLogField(value: String): String {
        return value
            .replace(Regex("[\\r\\n|]"), " ")
            .replace(Regex("\\s+"), " ")
            .trim()
            .take(MAX_LOG_FIELD_LENGTH)
    }

    fun parseBlockedLog(line: String): BlockedLogEntry? {
        val parts = line.split(" | ", limit = 3)
        if (parts.size < 3) return null
        return BlockedLogEntry(
            timestamp = parts[0].trim(),
            number = parts[1].trim(),
            reason = parts[2].trim(),
            rawLine = line
        )
    }

    fun loadSettings(context: Context): FilterSettings {
        synchronized(logLock) {
            migrateLegacyLogsIfNeeded(context)
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return FilterSettings(
            blockAllOperators = prefs.getBoolean("block_operators", true),
            blockTvAndIsp = prefs.getBoolean("block_tv_isp", true),
            block0850 = prefs.getBoolean("block_0850", true),
            block444 = prefs.getBoolean("block_444", true),
            block0800And0900 = prefs.getBoolean("block_0800", true),
            blockVoipCallCenters = prefs.getBoolean("block_voip", false),
            blockHidden = prefs.getBoolean("block_hidden", true),
            blockForeign = prefs.getBoolean("block_foreign", false),
            contactsOnlyMode = prefs.getBoolean("contacts_only", false),
            allowContacts = prefs.getBoolean("allow_contacts", true),
            onlineLookupEnabled = prefs.getBoolean("online_lookup_enabled", false),
            useNoSorgulama = prefs.getBoolean("online_use_nosorgulama", true),
            useKiminTelefonu = prefs.getBoolean("online_use_kimintelefonu", true),
            useSikayetvar = prefs.getBoolean("online_use_sikayetvar", true),
            onlineProxyMode = OnlineProxyMode.fromStorageKey(
                prefs.getString("online_proxy_mode", OnlineProxyMode.ORBOT_SOCKS5.storageKey)
            ),
            customProxyHost = prefs.getString("online_proxy_host", ProxyTunnel.ORBOT_HOST)
                ?.trim()
                ?.takeIf { ProxyTunnel.isValidProxyHost(it) }
                ?: ProxyTunnel.ORBOT_HOST,
            customProxyPort = prefs.getInt("online_proxy_port", ProxyTunnel.ORBOT_SOCKS5_PORT)
                .takeIf { ProxyTunnel.isValidProxyPort(it) }
                ?: ProxyTunnel.ORBOT_SOCKS5_PORT,
            customRegexList = prefs.getStringSet("custom_regex", emptySet())?.toSet() ?: emptySet(),
            whitelist = prefs.getStringSet("whitelist", emptySet())?.toSet() ?: emptySet()
        )
    }

    fun saveSettings(context: Context, settings: FilterSettings) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val safeProxyHost = settings.customProxyHost.trim()
            .takeIf { ProxyTunnel.isValidProxyHost(it) }
            ?: ProxyTunnel.ORBOT_HOST
        val safeProxyPort = settings.customProxyPort
            .takeIf { ProxyTunnel.isValidProxyPort(it) }
            ?: ProxyTunnel.ORBOT_SOCKS5_PORT
        prefs.edit()
            .putBoolean("block_operators", settings.blockAllOperators)
            .putBoolean("block_tv_isp", settings.blockTvAndIsp)
            .putBoolean("block_0850", settings.block0850)
            .putBoolean("block_444", settings.block444)
            .putBoolean("block_0800", settings.block0800And0900)
            .putBoolean("block_voip", settings.blockVoipCallCenters)
            .putBoolean("block_hidden", settings.blockHidden)
            .putBoolean("block_foreign", settings.blockForeign)
            .putBoolean("contacts_only", settings.contactsOnlyMode)
            .putBoolean("allow_contacts", settings.allowContacts)
            .putBoolean("online_lookup_enabled", settings.onlineLookupEnabled)
            .putBoolean("online_use_nosorgulama", settings.useNoSorgulama)
            .putBoolean("online_use_kimintelefonu", settings.useKiminTelefonu)
            .putBoolean("online_use_sikayetvar", settings.useSikayetvar)
            .putString("online_proxy_mode", settings.onlineProxyMode.storageKey)
            .putString("online_proxy_host", safeProxyHost)
            .putInt("online_proxy_port", safeProxyPort)
            .putStringSet("custom_regex", settings.customRegexList.toSet())
            .putStringSet("whitelist", settings.whitelist.toSet())
            .apply()
    }

    private fun migrateLegacyLogsIfNeeded(context: Context) {
        val settingsPrefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!settingsPrefs.contains(KEY_BLOCK_LOG)) return
        val legacy = settingsPrefs.getString(KEY_BLOCK_LOG, "").orEmpty()
        if (legacy.isNotBlank()) {
            val logPrefs = context.getSharedPreferences(LOGS_PREFS_NAME, Context.MODE_PRIVATE)
            if (logPrefs.getString(KEY_BLOCK_LOG, "").isNullOrBlank()) {
                logPrefs.edit().putString(KEY_BLOCK_LOG, legacy).apply()
            }
        }
        settingsPrefs.edit().remove(KEY_BLOCK_LOG).apply()
    }

    fun logBlockedCall(context: Context, number: String, reason: String) {
        synchronized(logLock) {
            migrateLegacyLogsIfNeeded(context)
            val prefs = context.getSharedPreferences(LOGS_PREFS_NAME, Context.MODE_PRIVATE)
            val timestamp = SimpleDateFormat("dd.MM HH:mm", Locale.getDefault()).format(Date())
            val safeNumber = sanitizeLogField(number).ifEmpty { "Gizli Numara" }
            val safeReason = sanitizeLogField(reason).ifEmpty { "Engellendi" }
            val entry = "$timestamp | $safeNumber | $safeReason"
            val current = prefs.getString(KEY_BLOCK_LOG, "") ?: ""
            val updated = (listOf(entry) + current.lines().filter { it.isNotBlank() })
                .take(100)
                .joinToString("\n")
            prefs.edit().putString(KEY_BLOCK_LOG, updated).apply()
        }
    }

    fun getBlockedLogs(context: Context): List<String> {
        synchronized(logLock) {
            migrateLegacyLogsIfNeeded(context)
            val prefs = context.getSharedPreferences(LOGS_PREFS_NAME, Context.MODE_PRIVATE)
            return (prefs.getString(KEY_BLOCK_LOG, "") ?: "")
                .lines()
                .filter { it.isNotBlank() }
        }
    }

    fun clearBlockedLogs(context: Context) {
        synchronized(logLock) {
            val settingsPrefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (settingsPrefs.contains(KEY_BLOCK_LOG)) {
                settingsPrefs.edit().remove(KEY_BLOCK_LOG).apply()
            }
            val prefs = context.getSharedPreferences(LOGS_PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().remove(KEY_BLOCK_LOG).apply()
        }
    }
}
