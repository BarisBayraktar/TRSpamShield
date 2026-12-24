package com.privacy.trspamshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TrSpamEngineTest {

    @Test
    fun normalizeTrNumber_handlesPrefixesAndFormatting() {
        assertEquals("5325320000", TrSpamEngine.normalizeTrNumber("+90 532 532 00 00"))
        assertEquals("8502221222", TrSpamEngine.normalizeTrNumber("0090 850 222 12 22"))
        assertEquals("4441444", TrSpamEngine.normalizeTrNumber("0444 1 444"))
        assertEquals("2129001234", TrSpamEngine.normalizeTrNumber("0 (212) 900-12-34"))
        assertEquals("9001234567", TrSpamEngine.normalizeTrNumber("900 123 45 67"))
        assertEquals("9001234567", TrSpamEngine.normalizeTrNumber("0900 123 45 67"))
        assertEquals("9001234567", TrSpamEngine.normalizeTrNumber("+90 900 123 45 67"))
        assertEquals("532", TrSpamEngine.normalizeTrNumber("+90 532"))
        assertEquals("5321234567", TrSpamEngine.normalizeTrNumber("905321234567"))
        assertEquals("4441444", TrSpamEngine.normalizeTrNumber("904441444"))
        assertEquals("", TrSpamEngine.normalizeTrNumber("Banka"))
    }

    @Test
    fun isForeignNumber_distinguishesTurkishAndForeignNumbers() {
        assertTrue(TrSpamEngine.isForeignNumber("+1 555 123 4567"))
        assertTrue(TrSpamEngine.isForeignNumber("0049 30 123456"))
        assertTrue(TrSpamEngine.isForeignNumber("+44.20.7946.0958"))
        assertFalse(TrSpamEngine.isForeignNumber("+90 532 123 4567"))
        assertFalse(TrSpamEngine.isForeignNumber("0090 532 123 4567"))
        assertFalse(TrSpamEngine.isForeignNumber("0532 123 4567"))
    }

    @Test
    fun evaluate_handlesHiddenNumbersAndPresentationFlags() {
        val blocked = TrSpamEngine.evaluate(null, isContact = false, FilterSettings(blockHidden = true))
        assertTrue(blocked.shouldBlock)

        val blockedByPresentation = TrSpamEngine.evaluate(
            rawNumber = "05331234567",
            isContact = false,
            settings = FilterSettings(blockHidden = true),
            isHiddenPresentation = true
        )
        assertTrue(blockedByPresentation.shouldBlock)
        assertEquals("Gizli Numara", blockedByPresentation.reason)

        val blockedToken = TrSpamEngine.evaluate("anonymous", isContact = false, FilterSettings(blockHidden = true))
        assertTrue(blockedToken.shouldBlock)

        val allowed = TrSpamEngine.evaluate("", isContact = false, FilterSettings(blockHidden = false))
        assertFalse(allowed.shouldBlock)
    }

    @Test
    fun evaluate_whitelistAndContactsTakePriority() {
        val settings = FilterSettings(whitelist = setOf("0850 222 12 22", "Banka"))
        val whitelisted = TrSpamEngine.evaluate("+908502221222", isContact = false, settings)
        assertFalse(whitelisted.shouldBlock)
        assertEquals("Beyaz Liste", whitelisted.reason)

        // Rakam içermeyen beyaz liste kaydı gizli numaralara izin vermemelidir
        val hiddenStillBlocked = TrSpamEngine.evaluate("private", isContact = false, settings)
        assertTrue(hiddenStillBlocked.shouldBlock)

        val contact = TrSpamEngine.evaluate("0850 123 45 67", isContact = true, FilterSettings(allowContacts = true))
        assertFalse(contact.shouldBlock)
        assertEquals("Rehberde Kayıtlı", contact.reason)
    }

    @Test
    fun evaluate_blocksSpamCategoriesAndAllowsCleanNumbers() {
        val settings = FilterSettings()

        assertTrue(TrSpamEngine.evaluate("444 1 444", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0532 532 00 00", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("+90 532", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0212 473 73 73", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0850 123 45 67", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0800 123 45 67", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("900 123 45 67", isContact = false, settings).shouldBlock)

        // VoIP blokları varsayılan olarak kapalıdır, açıldığında engeller
        assertFalse(TrSpamEngine.evaluate("0212 912 34 56", isContact = false, settings).shouldBlock)
        assertFalse(TrSpamEngine.evaluate("+902168220139", isContact = false, settings).shouldBlock)
        val voipEnabled = FilterSettings(blockVoipCallCenters = true)
        assertTrue(TrSpamEngine.evaluate("0212 912 34 56", isContact = false, voipEnabled).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("+902168220139", isContact = false, voipEnabled).shouldBlock)

        val clean = TrSpamEngine.evaluate("0533 123 45 67", isContact = false, settings)
        assertFalse(clean.shouldBlock)
        assertEquals("Temiz", clean.reason)
        assertFalse(clean.isDefinitive)

        // Beyaz liste ve rehber eşleşmeleri kesin (isDefinitive=true) olmalı, çevrimiçi sorguya düşmemelidir
        val whitelisted = TrSpamEngine.evaluate(
            "0533 123 45 67",
            isContact = false,
            settings.copy(whitelist = setOf("05331234567"))
        )
        assertFalse(whitelisted.shouldBlock)
        assertTrue(whitelisted.isDefinitive)

        val contact = TrSpamEngine.evaluate("0533 123 45 67", isContact = true, settings)
        assertFalse(contact.shouldBlock)
        assertTrue(contact.isDefinitive)
    }

    @Test
    fun onlineLookupMustNeverRunWhenContactsPermissionIsUnavailable() {
        val raw = FilterSettings(contactsOnlyMode = true, onlineLookupEnabled = true)

        val withoutPerm = TrSpamEngine.resolveEffectiveSettings(raw, hasContactsPermission = false)
        assertFalse(withoutPerm.contactsOnlyMode)
        assertFalse(withoutPerm.onlineLookupEnabled)

        val withPerm = TrSpamEngine.resolveEffectiveSettings(raw, hasContactsPermission = true)
        assertTrue(withPerm.contactsOnlyMode)
        assertTrue(withPerm.onlineLookupEnabled)
    }

    @Test
    fun evaluate_appliesContactsOnlyForeignAndCustomRegex() {
        val contactsOnly = FilterSettings(contactsOnlyMode = true, allowContacts = false)
        assertTrue(TrSpamEngine.evaluate("0533 123 45 67", isContact = false, contactsOnly).shouldBlock)
        assertFalse(TrSpamEngine.evaluate("0533 123 45 67", isContact = true, contactsOnly).shouldBlock)
        assertTrue(TrSpamEngine.evaluate(null, isContact = false, contactsOnly.copy(blockHidden = false)).shouldBlock)

        val foreignBlocked = FilterSettings(blockForeign = true)
        assertTrue(TrSpamEngine.evaluate("+44 20 7946 0958", isContact = false, foreignBlocked).shouldBlock)

        // blockForeign kapalıyken yabancı numaralar Türkiye bloklarıyla çakışmamalıdır
        val foreignAllowed = FilterSettings(blockForeign = false, blockVoipCallCenters = true, block0850 = true)
        assertFalse(TrSpamEngine.evaluate("+31 25 123 456", isContact = false, foreignAllowed).shouldBlock)
        assertFalse(TrSpamEngine.evaluate("+850 123 4567", isContact = false, foreignAllowed).shouldBlock)

        val customRegex = FilterSettings(customRegexList = setOf("^555123\\d{4}$", "^0212444.*", "[bozuk"))
        assertTrue(TrSpamEngine.evaluate("0555 123 45 67", isContact = false, customRegex).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("+90 212 444 12 34", isContact = false, customRegex).shouldBlock)
        assertFalse(TrSpamEngine.isValidRegex("[bozuk"))
        assertTrue(TrSpamEngine.isValidRegex("^0212444.*"))
    }

    @Test
    fun parseBlockedLog_extractsEntryFields() {
        val parsed = TrSpamEngine.parseBlockedLog("03.12 15:40 | 08502221222 | 0850 Çağrı Merkezi / Pazarlama")
        assertNotNull(parsed)
        assertEquals("03.12 15:40", parsed?.timestamp)
        assertEquals("08502221222", parsed?.number)
        assertEquals("0850 Çağrı Merkezi / Pazarlama", parsed?.reason)

        assertNull(TrSpamEngine.parseBlockedLog("hatali satir"))
    }

    @Test
    fun securityHardening_rejectsUnsafeRegexAndSanitizesLogFields() {
        assertFalse(TrSpamEngine.isValidRegex("(\\d+)+x"))
        assertFalse(TrSpamEngine.isValidRegex("((\\d)+)+x"))
        assertFalse(TrSpamEngine.isValidRegex("((a|b))+x"))
        assertFalse(TrSpamEngine.isValidRegex("(.*)*9"))
        assertFalse(TrSpamEngine.isValidRegex("(a|aa)+"))
        assertFalse(TrSpamEngine.isValidRegex("(.*)\\1+"))
        assertFalse(TrSpamEngine.isValidRegex("(?=\\d+)0212"))
        assertFalse(TrSpamEngine.isValidRegex("\\d{5,2}"))
        assertFalse(TrSpamEngine.isValidRegex("\\d{500}"))
        assertFalse(TrSpamEngine.isValidRegex("^" + "1".repeat(200)))
        assertFalse(TrSpamEngine.isValidRegex("^0212\n123"))

        assertTrue(TrSpamEngine.isValidRegex("^(800|900)\\d{7}$"))
        assertTrue(TrSpamEngine.isValidRegex("^(\\+90|0)?212\\d{7}$"))
        assertTrue(TrSpamEngine.isValidRegex("^(\\+90|0)?(212|216)\\d{7}$"))

        val sanitized = TrSpamEngine.sanitizeLogField("0532\n123 | sahte\r\nsatir")
        assertFalse(sanitized.contains('\n'))
        assertFalse(sanitized.contains('\r'))
        assertFalse(sanitized.contains('|'))
        assertEquals("0532 123 sahte satir", sanitized)
    }
}
