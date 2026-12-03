package com.privacy.trspamshield

/**
 * Reflection kullanmayan, R8 full-mode ve JVM birim testleriyle uyumlu
 * JSON ayar yedekleme ve geri yükleme yardımcısı.
 */
object SettingsBackup {
    const val SCHEMA_VERSION = 1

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
        "customRegexList",
        "whitelist"
    )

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
            val parsed = JsonParser(rawJson).parseRootObject()
            require(parsed.keys.any { it in KNOWN_KEYS }) {
                "Geçerli TRSpamShield yedek verisi bulunamadı"
            }

            val versionValue = parsed["schemaVersion"]
            if (versionValue != null) {
                val version = (versionValue as? Number)?.toInt()
                    ?: throw IllegalArgumentException("Geçersiz schemaVersion alanı")
                require(version == SCHEMA_VERSION) {
                    "Desteklenmeyen yedek sürümü: $version"
                }
            }

            val defaults = FilterSettings()
            fun boolField(key: String, default: Boolean): Boolean {
                val value = parsed[key] ?: return default
                return value as? Boolean
                    ?: throw IllegalArgumentException("'$key' alanı boolean olmalıdır")
            }

            fun stringSetField(key: String): Set<String> {
                val value = parsed[key] ?: return emptySet()
                val list = value as? List<*>
                    ?: throw IllegalArgumentException("'$key' alanı dizi olmalıdır")
                return list.mapNotNull { item ->
                    val str = item as? String
                        ?: throw IllegalArgumentException("'$key' dizisi yalnızca metin içermelidir")
                    str.trim().takeIf { it.isNotEmpty() }
                }.toSet()
            }

            val customRegex = stringSetField("customRegexList")
                .filter { TrSpamEngine.isValidRegex(it) }
                .toSet()
            val whitelist = stringSetField("whitelist")
                .filter { TrSpamEngine.normalizeTrNumber(it).isNotEmpty() }
                .toSet()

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
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            skipWhitespace()
            val result = ArrayList<Any?>()
            if (peek() == ']') {
                pos++
                return result
            }
            while (true) {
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
