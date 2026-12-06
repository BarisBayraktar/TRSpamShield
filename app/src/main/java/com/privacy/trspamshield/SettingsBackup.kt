package com.privacy.trspamshield

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Signal benzeri 30 haneli parolalı şifreli yedekleme (PBKDF2-HMAC-SHA256 + AES-256-GCM + AAD)
 * ve reflection kullanmayan, R8 full-mode ve JVM birim testleriyle uyumlu JSON serileştirici.
 */
object SettingsBackup {
    const val SCHEMA_VERSION = 3
    const val MAX_BACKUP_BYTES = 256 * 1024
    const val PASSPHRASE_DIGIT_COUNT = 30
    const val DEFAULT_KDF_ITERATIONS = 250_000

    private const val MAX_JSON_DEPTH = 16
    private const val MAX_JSON_OBJECT_KEYS = 64
    private const val MAX_JSON_ARRAY_ITEMS = 2048
    private const val MIN_KDF_ITERATIONS = 100_000
    private const val MAX_KDF_ITERATIONS = 1_000_000
    private const val FORMAT_VERSION: Byte = 1
    private const val SALT_BYTES = 32
    private const val IV_BYTES = 12
    private const val AES_KEY_BITS = 256
    private const val GCM_TAG_BITS = 128
    private const val HEADER_SIZE = 4 + 1 + 4 + 1 + SALT_BYTES + 1 + IV_BYTES
    private val MAGIC = byteArrayOf('T'.code.toByte(), 'R'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte())

    private val KNOWN_KEYS = setOf(
        "schemaVersion",
        "blockAllOperators",
        "blockTvAndIsp",
        "block0850",
        "block444",
        "block0800And0900",
        "blockVoipCallCenters",
        "blockHidden",
        "blockForeign",
        "contactsOnlyMode",
        "allowContacts",
        "onlineLookupEnabled",
        "useNoSorgulama",
        "useKiminTelefonu",
        "useSikayetvar",
        "onlineProxyMode",
        "customProxyHost",
        "customProxyPort",
        "customRegexList",
        "whitelist"
    )

    fun generatePassphrase(random: SecureRandom = SecureRandom()): String {
        val sb = StringBuilder(PASSPHRASE_DIGIT_COUNT + 5)
        for (i in 0 until PASSPHRASE_DIGIT_COUNT) {
            if (i > 0 && i % 5 == 0) sb.append(' ')
            sb.append(random.nextInt(10))
        }
        return sb.toString()
    }

    fun normalizePassphrase(passphrase: String): String {
        return passphrase.replace(Regex("[\\s-]"), "")
    }

    fun isValidPassphrase(passphrase: String): Boolean {
        val normalized = normalizePassphrase(passphrase)
        return normalized.length == PASSPHRASE_DIGIT_COUNT && normalized.all { it in '0'..'9' }
    }

    fun isEncryptedBackup(data: ByteArray): Boolean {
        if (data.size < MAGIC.size) return false
        for (i in MAGIC.indices) {
            if (data[i] != MAGIC[i]) return false
        }
        return true
    }

    fun readBoundedBytes(inputStream: InputStream, maxBytes: Int = MAX_BACKUP_BYTES): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = inputStream.read(buffer)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw IllegalArgumentException("Yedek dosyası çok büyük (en fazla ${maxBytes / 1024} KB)")
            }
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }

    fun encryptBackup(
        settings: FilterSettings,
        passphrase: String,
        iterations: Int = DEFAULT_KDF_ITERATIONS,
        random: SecureRandom = SecureRandom()
    ): ByteArray {
        require(isValidPassphrase(passphrase)) {
            "Parola tam olarak $PASSPHRASE_DIGIT_COUNT rakamdan oluşmalıdır"
        }
        require(iterations in MIN_KDF_ITERATIONS..MAX_KDF_ITERATIONS) {
            "Geçersiz KDF iterasyon sayısı"
        }

        val plaintext = exportToJson(settings).toByteArray(Charsets.UTF_8)
        val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
        val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }

        val header = ByteBuffer.allocate(HEADER_SIZE)
            .put(MAGIC)
            .put(FORMAT_VERSION)
            .putInt(iterations)
            .put(SALT_BYTES.toByte())
            .put(salt)
            .put(IV_BYTES.toByte())
            .put(iv)
            .array()

        val passChars = normalizePassphrase(passphrase).toCharArray()
        var keyBytes: ByteArray? = null
        try {
            keyBytes = deriveAesKey(passChars, salt, iterations)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(keyBytes, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            cipher.updateAAD(header)
            val ciphertext = cipher.doFinal(plaintext)
            return ByteArray(header.size + ciphertext.size).apply {
                System.arraycopy(header, 0, this, 0, header.size)
                System.arraycopy(ciphertext, 0, this, header.size, ciphertext.size)
            }
        } finally {
            Arrays.fill(passChars, '\u0000')
            Arrays.fill(plaintext, 0.toByte())
            keyBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun decryptBackup(data: ByteArray, passphrase: String): Result<FilterSettings> {
        return runCatching {
            require(data.size <= MAX_BACKUP_BYTES) {
                "Yedek dosyası çok büyük (en fazla ${MAX_BACKUP_BYTES / 1024} KB)"
            }
            require(isEncryptedBackup(data)) {
                "Geçerli şifreli TRSpamShield yedek dosyası değil"
            }
            require(data.size >= HEADER_SIZE + (GCM_TAG_BITS / 8)) {
                "Yedek dosyası eksik veya bozuk"
            }
            require(isValidPassphrase(passphrase)) {
                "Parola tam olarak $PASSPHRASE_DIGIT_COUNT rakamdan oluşmalıdır"
            }

            val buffer = ByteBuffer.wrap(data)
            buffer.position(MAGIC.size)
            val version = buffer.get()
            require(version == FORMAT_VERSION) {
                "Desteklenmeyen şifreli yedek sürümü: $version"
            }
            val iterations = buffer.int
            require(iterations in MIN_KDF_ITERATIONS..MAX_KDF_ITERATIONS) {
                "Geçersiz KDF iterasyon sayısı"
            }
            val saltLen = buffer.get().toInt() and 0xFF
            require(saltLen == SALT_BYTES) { "Geçersiz salt uzunluğu" }
            val salt = ByteArray(SALT_BYTES)
            buffer.get(salt)

            val ivLen = buffer.get().toInt() and 0xFF
            require(ivLen == IV_BYTES) { "Geçersiz IV uzunluğu" }
            val iv = ByteArray(IV_BYTES)
            buffer.get(iv)

            val header = data.copyOfRange(0, HEADER_SIZE)
            val ciphertext = data.copyOfRange(HEADER_SIZE, data.size)

            val passChars = normalizePassphrase(passphrase).toCharArray()
            var keyBytes: ByteArray? = null
            var plaintext: ByteArray? = null
            try {
                keyBytes = deriveAesKey(passChars, salt, iterations)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(keyBytes, "AES"),
                    GCMParameterSpec(GCM_TAG_BITS, iv)
                )
                cipher.updateAAD(header)
                val decryptedBytes: ByteArray = try {
                    cipher.doFinal(ciphertext)
                } catch (_: AEADBadTagException) {
                    throw IllegalArgumentException("Parola hatalı veya yedek dosyası bozulmuş")
                }
                plaintext = decryptedBytes
                val json = String(decryptedBytes, Charsets.UTF_8)
                importFromJson(json).getOrThrow()
            } finally {
                Arrays.fill(passChars, '\u0000')
                keyBytes?.let { Arrays.fill(it, 0.toByte()) }
                plaintext?.let { Arrays.fill(it, 0.toByte()) }
            }
        }
    }

    private fun deriveAesKey(passphrase: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passphrase, salt, iterations, AES_KEY_BITS)
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun exportToJson(settings: FilterSettings): String {
        val sb = StringBuilder()
        sb.append("{\n")
        sb.append("  \"schemaVersion\": ").append(SCHEMA_VERSION).append(",\n")
        sb.append("  \"blockAllOperators\": ").append(settings.blockAllOperators).append(",\n")
        sb.append("  \"blockTvAndIsp\": ").append(settings.blockTvAndIsp).append(",\n")
        sb.append("  \"block0850\": ").append(settings.block0850).append(",\n")
        sb.append("  \"block444\": ").append(settings.block444).append(",\n")
        sb.append("  \"block0800And0900\": ").append(settings.block0800And0900).append(",\n")
        sb.append("  \"blockVoipCallCenters\": ").append(settings.blockVoipCallCenters).append(",\n")
        sb.append("  \"blockHidden\": ").append(settings.blockHidden).append(",\n")
        sb.append("  \"blockForeign\": ").append(settings.blockForeign).append(",\n")
        sb.append("  \"contactsOnlyMode\": ").append(settings.contactsOnlyMode).append(",\n")
        sb.append("  \"allowContacts\": ").append(settings.allowContacts).append(",\n")
        sb.append("  \"onlineLookupEnabled\": ").append(settings.onlineLookupEnabled).append(",\n")
        sb.append("  \"useNoSorgulama\": ").append(settings.useNoSorgulama).append(",\n")
        sb.append("  \"useKiminTelefonu\": ").append(settings.useKiminTelefonu).append(",\n")
        sb.append("  \"useSikayetvar\": ").append(settings.useSikayetvar).append(",\n")
        sb.append("  \"onlineProxyMode\": \"")
        appendEscaped(sb, settings.onlineProxyMode.storageKey)
        sb.append("\",\n")
        sb.append("  \"customProxyHost\": \"")
        appendEscaped(sb, settings.customProxyHost)
        sb.append("\",\n")
        sb.append("  \"customProxyPort\": ").append(settings.customProxyPort).append(",\n")
        sb.append("  \"customRegexList\": ")
        appendStringArray(sb, settings.customRegexList.sorted())
        sb.append(",\n")
        sb.append("  \"whitelist\": ")
        appendStringArray(sb, settings.whitelist.sorted())
        sb.append("\n}\n")
        return sb.toString()
    }

    fun importFromJson(rawJson: String): Result<FilterSettings> {
        return runCatching {
            require(rawJson.length <= MAX_BACKUP_BYTES) {
                "Yedek verisi çok büyük (en fazla ${MAX_BACKUP_BYTES / 1024} KB)"
            }
            val parsed = JsonParser(rawJson).parseRootObject()
            require(parsed.keys.any { it in KNOWN_KEYS }) {
                "Geçerli TRSpamShield yedek verisi bulunamadı"
            }

            val versionValue = parsed["schemaVersion"]
            if (versionValue != null) {
                require(versionValue is Long) {
                    "Geçersiz schemaVersion alanı"
                }
                val version = versionValue.toInt()
                require(versionValue == version.toLong() && version in 1..SCHEMA_VERSION) {
                    "Desteklenmeyen yedek sürümü: $versionValue"
                }
            }

            val defaults = FilterSettings()
            fun boolField(key: String, default: Boolean): Boolean {
                val value = parsed[key] ?: return default
                return value as? Boolean
                    ?: throw IllegalArgumentException("'$key' alanı boolean olmalıdır")
            }

            fun stringSetField(key: String, maxItems: Int): List<String> {
                val value = parsed[key] ?: return emptyList()
                val list = value as? List<*>
                    ?: throw IllegalArgumentException("'$key' alanı dizi olmalıdır")
                require(list.size <= maxItems) {
                    "'$key' alanı en fazla $maxItems öğe içerebilir"
                }
                return list.mapNotNull { item ->
                    val str = item as? String
                        ?: throw IllegalArgumentException("'$key' dizisi yalnızca metin içermelidir")
                    str.trim().takeIf { it.isNotEmpty() }
                }
            }

            val customRegex = stringSetField("customRegexList", TrSpamEngine.MAX_CUSTOM_REGEX_COUNT)
                .filter { TrSpamEngine.isValidRegex(it) }
                .toSet()
            val whitelist = stringSetField("whitelist", TrSpamEngine.MAX_WHITELIST_COUNT)
                .filter {
                    it.length <= TrSpamEngine.MAX_WHITELIST_ENTRY_LENGTH &&
                        TrSpamEngine.normalizeTrNumber(it).isNotEmpty()
                }
                .toSet()

            val proxyModeRaw = parsed["onlineProxyMode"]
            val onlineProxyMode = if (proxyModeRaw == null) {
                defaults.onlineProxyMode
            } else {
                val str = proxyModeRaw as? String
                    ?: throw IllegalArgumentException("'onlineProxyMode' alanı metin olmalıdır")
                OnlineProxyMode.fromStorageKey(str)
            }

            val proxyHostRaw = parsed["customProxyHost"]
            val customProxyHost = if (proxyHostRaw == null) {
                defaults.customProxyHost
            } else {
                val str = (proxyHostRaw as? String)?.trim()
                    ?: throw IllegalArgumentException("'customProxyHost' alanı metin olmalıdır")
                if (ProxyTunnel.isValidProxyHost(str)) str else defaults.customProxyHost
            }

            val proxyPortRaw = parsed["customProxyPort"]
            val customProxyPort = if (proxyPortRaw == null) {
                defaults.customProxyPort
            } else {
                val portLong = proxyPortRaw as? Long
                    ?: throw IllegalArgumentException("'customProxyPort' alanı tam sayı olmalıdır")
                val portInt = portLong.toInt()
                if (portLong == portInt.toLong() && ProxyTunnel.isValidProxyPort(portInt)) {
                    portInt
                } else {
                    defaults.customProxyPort
                }
            }

            FilterSettings(
                blockAllOperators = boolField("blockAllOperators", defaults.blockAllOperators),
                blockTvAndIsp = boolField("blockTvAndIsp", defaults.blockTvAndIsp),
                block0850 = boolField("block0850", defaults.block0850),
                block444 = boolField("block444", defaults.block444),
                block0800And0900 = boolField("block0800And0900", defaults.block0800And0900),
                blockVoipCallCenters = boolField("blockVoipCallCenters", defaults.blockVoipCallCenters),
                blockHidden = boolField("blockHidden", defaults.blockHidden),
                blockForeign = boolField("blockForeign", defaults.blockForeign),
                contactsOnlyMode = boolField("contactsOnlyMode", defaults.contactsOnlyMode),
                allowContacts = boolField("allowContacts", defaults.allowContacts),
                onlineLookupEnabled = boolField("onlineLookupEnabled", defaults.onlineLookupEnabled),
                useNoSorgulama = boolField("useNoSorgulama", defaults.useNoSorgulama),
                useKiminTelefonu = boolField("useKiminTelefonu", defaults.useKiminTelefonu),
                useSikayetvar = boolField("useSikayetvar", defaults.useSikayetvar),
                onlineProxyMode = onlineProxyMode,
                customProxyHost = customProxyHost,
                customProxyPort = customProxyPort,
                customRegexList = customRegex,
                whitelist = whitelist
            )
        }
    }

    private fun appendStringArray(sb: StringBuilder, values: List<String>) {
        if (values.isEmpty()) {
            sb.append("[]")
            return
        }
        sb.append("[\n")
        values.forEachIndexed { index, value ->
            sb.append("    \"")
            appendEscaped(sb, value)
            sb.append("\"")
            if (index < values.lastIndex) sb.append(",")
            sb.append("\n")
        }
        sb.append("  ]")
    }

    private fun appendEscaped(sb: StringBuilder, value: String) {
        for (ch in value) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u")
                        sb.append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
    }

    private class JsonParser(private val input: String) {
        private var pos = 0
        private var depth = 0

        fun parseRootObject(): Map<String, Any?> {
            skipWhitespace()
            val obj = parseObject()
            skipWhitespace()
            if (pos != input.length) {
                throw IllegalArgumentException("JSON sonunda beklenmeyen karakter")
            }
            return obj
        }

        private fun parseValue(): Any? {
            skipWhitespace()
            if (pos >= input.length) throw IllegalArgumentException("Beklenmeyen JSON sonu")
            return when (input[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Beklenmeyen karakter: '${input[pos]}'")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            enterNested()
            try {
                expect('{')
                skipWhitespace()
                val result = LinkedHashMap<String, Any?>()
                if (peek() == '}') {
                    pos++
                    return result
                }
                while (true) {
                    skipWhitespace()
                    val key = parseString()
                    skipWhitespace()
                    expect(':')
                    val value = parseValue()
                    if (result.size >= MAX_JSON_OBJECT_KEYS && key !in result) {
                        throw IllegalArgumentException("JSON nesnesi çok fazla anahtar içeriyor")
                    }
                    result[key] = value
                    skipWhitespace()
                    when (peek()) {
                        ',' -> pos++
                        '}' -> {
                            pos++
                            return result
                        }
                        else -> throw IllegalArgumentException("Nesne içinde ',' veya '}' bekleniyordu")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseArray(): List<Any?> {
            enterNested()
            try {
                expect('[')
                skipWhitespace()
                val result = ArrayList<Any?>()
                if (peek() == ']') {
                    pos++
                    return result
                }
                while (true) {
                    if (result.size >= MAX_JSON_ARRAY_ITEMS) {
                        throw IllegalArgumentException("JSON dizisi çok fazla öğe içeriyor")
                    }
                    result.add(parseValue())
                    skipWhitespace()
                    when (peek()) {
                        ',' -> pos++
                        ']' -> {
                            pos++
                            return result
                        }
                        else -> throw IllegalArgumentException("Dizi içinde ',' veya ']' bekleniyordu")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun enterNested() {
            depth++
            if (depth > MAX_JSON_DEPTH) {
                throw IllegalArgumentException("JSON iç içe geçme derinliği sınırını aşıyor")
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < input.length) {
                val ch = input[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= input.length) throw IllegalArgumentException("Eksik kaçış dizisi")
                        when (val esc = input[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > input.length) {
                                    throw IllegalArgumentException("Eksik unicode kaçış dizisi")
                                }
                                val hex = input.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw IllegalArgumentException("Geçersiz unicode kaçışı: \\u$hex")
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> throw IllegalArgumentException("Geçersiz kaçış karakteri: \\$esc")
                        }
                    }
                    else -> {
                        if (ch.code < 0x20) {
                            throw IllegalArgumentException("Metin içinde geçersiz kontrol karakteri")
                        }
                        sb.append(ch)
                    }
                }
            }
            throw IllegalArgumentException("Kapatılmamış JSON metni")
        }

        private fun parseLiteral(literal: String, value: Any?): Any? {
            if (!input.startsWith(literal, pos)) {
                throw IllegalArgumentException("Beklenmeyen değer: '$literal' bekleniyordu")
            }
            pos += literal.length
            return value
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek() == '-') pos++
            var hasDigits = false
            while (pos < input.length && input[pos] in '0'..'9') {
                hasDigits = true
                pos++
            }
            var isFloat = false
            if (pos < input.length && input[pos] == '.') {
                isFloat = true
                pos++
                while (pos < input.length && input[pos] in '0'..'9') pos++
            }
            if (pos < input.length && (input[pos] == 'e' || input[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < input.length && (input[pos] == '+' || input[pos] == '-')) pos++
                while (pos < input.length && input[pos] in '0'..'9') pos++
            }
            if (!hasDigits) throw IllegalArgumentException("Geçersiz sayı")
            val token = input.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: throw IllegalArgumentException("Geçersiz sayı: $token")
            } else {
                token.toLongOrNull() ?: throw IllegalArgumentException("Geçersiz sayı: $token")
            }
        }

        private fun skipWhitespace() {
            while (pos < input.length) {
                when (input[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        private fun expect(expected: Char) {
            if (pos >= input.length || input[pos] != expected) {
                throw IllegalArgumentException("'$expected' bekleniyordu")
            }
            pos++
        }

        private fun peek(): Char? = if (pos < input.length) input[pos] else null
    }
}
