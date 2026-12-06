package com.privacy.trspamshield

import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsBackupTest {

    @Test
    fun generatePassphrase_producesValid30DigitGroupedPassphrase() {
        val p1 = SettingsBackup.generatePassphrase()
        val p2 = SettingsBackup.generatePassphrase()

        assertTrue(SettingsBackup.isValidPassphrase(p1))
        assertEquals(6, p1.split(' ').size)
        assertEquals(30, SettingsBackup.normalizePassphrase(p1).length)
        assertNotEquals(p1, p2)
        assertFalse(SettingsBackup.isValidPassphrase("12345"))
        assertFalse(SettingsBackup.isValidPassphrase("12345 67890 12345 67890 12345 6789a"))
    }

    @Test
    fun encryptAndDecryptBackup_roundTripsAndVerifiesPassphraseAndIntegrity() {
        val original = FilterSettings(
            blockAllOperators = false,
            blockTvAndIsp = true,
            block0850 = false,
            block444 = true,
            block0800And0900 = false,
            blockVoipCallCenters = true,
            blockHidden = false,
            blockForeign = true,
            contactsOnlyMode = true,
            allowContacts = true,
            onlineLookupEnabled = true,
            useNoSorgulama = true,
            useKiminTelefonu = false,
            useSikayetvar = true,
            onlineProxyMode = OnlineProxyMode.ORBOT_SOCKS5,
            customProxyHost = "127.0.0.1",
            customProxyPort = 1080,
            customRegexList = setOf("^555123\\d{4}$", "^0212444.*"),
            whitelist = setOf("0850 222 12 22", "+90 532 111 22 33")
        )
        val passphrase = SettingsBackup.generatePassphrase()
        val encrypted = SettingsBackup.encryptBackup(
            settings = original,
            passphrase = passphrase,
            iterations = 100_000
        )

        assertTrue(SettingsBackup.isEncryptedBackup(encrypted))

        // Boşluksuz/tireli parola ile de açılmalıdır
        val dashFormatted = SettingsBackup.normalizePassphrase(passphrase).chunked(5).joinToString("-")
        val restored = SettingsBackup.decryptBackup(encrypted, dashFormatted)
        assertTrue(restored.isSuccess)
        assertEquals(original, restored.getOrThrow())

        // Yanlış parola reddedilmelidir
        val wrongPassphrase = SettingsBackup.generatePassphrase()
        assertTrue(SettingsBackup.decryptBackup(encrypted, wrongPassphrase).isFailure)

        // Şifreli gövde kurcalandığında GCM doğrulaması reddetmelidir
        val tamperedBody = encrypted.copyOf()
        tamperedBody[tamperedBody.lastIndex] = (tamperedBody[tamperedBody.lastIndex].toInt() xor 0xFF).toByte()
        assertTrue(SettingsBackup.decryptBackup(tamperedBody, passphrase).isFailure)

        // Başlık (AAD) kurcalandığında GCM doğrulaması reddetmelidir
        val tamperedHeader = encrypted.copyOf()
        tamperedHeader[10] = (tamperedHeader[10].toInt() xor 0x01).toByte()
        assertTrue(SettingsBackup.decryptBackup(tamperedHeader, passphrase).isFailure)
    }

    @Test
    fun exportAndImport_roundTripsAllSettingsAndEscapedRegex() {
        val original = FilterSettings(
            blockAllOperators = false,
            blockTvAndIsp = true,
            block0850 = false,
            block444 = true,
            block0800And0900 = false,
            blockVoipCallCenters = true,
            blockHidden = false,
            blockForeign = true,
            contactsOnlyMode = true,
            allowContacts = true,
            onlineLookupEnabled = true,
            useNoSorgulama = true,
            useKiminTelefonu = false,
            useSikayetvar = true,
            onlineProxyMode = OnlineProxyMode.ORBOT_SOCKS5,
            customProxyHost = "127.0.0.1",
            customProxyPort = 1080,
            customRegexList = setOf("^555123\\d{4}$", "^0212444.*"),
            whitelist = setOf("0850 222 12 22", "+90 532 111 22 33")
        )

        val json = SettingsBackup.exportToJson(original)
        val restored = SettingsBackup.importFromJson(json)

        assertTrue(restored.isSuccess)
        assertEquals(original, restored.getOrThrow())
    }

    @Test
    fun import_sanitizesInvalidRegexAndNonDigitWhitelistAndAppliesDefaults() {
        val partialJson = """
            {
              "schemaVersion": 1,
              "blockForeign": true,
              "customRegexList": ["^0212945.*", "[bozuk", "(\\d+)+x", "  "],
              "whitelist": ["0850 222 00 00", "Banka", ""]
            }
        """.trimIndent()

        val restored = SettingsBackup.importFromJson(partialJson).getOrThrow()
        assertTrue(restored.blockForeign)
        assertTrue(restored.blockAllOperators)
        assertFalse(restored.blockVoipCallCenters)
        assertFalse(restored.onlineLookupEnabled)
        assertTrue(restored.useNoSorgulama)
        assertTrue(restored.useKiminTelefonu)
        assertTrue(restored.useSikayetvar)
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, restored.onlineProxyMode)
        assertEquals(ProxyTunnel.ORBOT_HOST, restored.customProxyHost)
        assertEquals(ProxyTunnel.ORBOT_SOCKS5_PORT, restored.customProxyPort)
        assertEquals(setOf("^0212945.*"), restored.customRegexList)
        assertEquals(setOf("0850 222 00 00"), restored.whitelist)
    }

    @Test
    fun import_rejectsCorruptDeepNestedOversizedAndInvalidBackups() {
        assertTrue(SettingsBackup.importFromJson("not json").isFailure)
        assertTrue(SettingsBackup.importFromJson("{}").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 99}""").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 1.5}""").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 1, "block0850": "evet"}""").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 1, "whitelist": "0850"}""").isFailure)

        // Aşırı sayıda anahtar içeren JSON reddedilmelidir
        val manyKeys = "{" + (1..80).joinToString(",") { "\"k$it\":true" } + "}"
        assertTrue(SettingsBackup.importFromJson(manyKeys).isFailure)

        // Derin iç içe geçmiş JSON StackOverflowError yerine temiz hata döndürmelidir
        val deepNested = "{\"a\":" + "[".repeat(40) + "]".repeat(40) + "}"
        assertTrue(SettingsBackup.importFromJson(deepNested).isFailure)

        // Dosya boyutu sınırını aşan akış reddedilmelidir
        val oversized = ByteArray(SettingsBackup.MAX_BACKUP_BYTES + 1)
        val readAttempt = runCatching {
            SettingsBackup.readBoundedBytes(ByteArrayInputStream(oversized))
        }
        assertTrue(readAttempt.isFailure)
    }
}
