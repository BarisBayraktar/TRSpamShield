package com.privacy.trspamshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrSpamEngineTest {

    @Test
    fun normalizeTrNumber_handlesPrefixesAndFormatting() {
        assertEquals("5325320000", TrSpamEngine.normalizeTrNumber("+90 532 532 00 00"))
        assertEquals("8502221222", TrSpamEngine.normalizeTrNumber("0090 850 222 12 22"))
        assertEquals("4441444", TrSpamEngine.normalizeTrNumber("0444 1 444"))
        assertEquals("2129001234", TrSpamEngine.normalizeTrNumber("0 (212) 900-12-34"))
    }

    @Test
    fun isForeignNumber_distinguishesTurkishAndForeignNumbers() {
        assertTrue(TrSpamEngine.isForeignNumber("+1 555 123 4567"))
        assertTrue(TrSpamEngine.isForeignNumber("0049 30 123456"))
        assertFalse(TrSpamEngine.isForeignNumber("+90 532 123 4567"))
        assertFalse(TrSpamEngine.isForeignNumber("0532 123 4567"))
    }

    @Test
    fun evaluate_handlesHiddenNumbersBasedOnSettings() {
        val blocked = TrSpamEngine.evaluate(null, isContact = false, FilterSettings(blockHidden = true))
        assertTrue(blocked.shouldBlock)

        val allowed = TrSpamEngine.evaluate("", isContact = false, FilterSettings(blockHidden = false))
        assertFalse(allowed.shouldBlock)
    }

    @Test
    fun evaluate_whitelistAndContactsTakePriority() {
        val settings = FilterSettings(whitelist = setOf("0850 222 12 22"))
        val whitelisted = TrSpamEngine.evaluate("+908502221222", isContact = false, settings)
        assertFalse(whitelisted.shouldBlock)
        assertEquals("Beyaz Liste", whitelisted.reason)

        val contact = TrSpamEngine.evaluate("0850 123 45 67", isContact = true, FilterSettings(allowContacts = true))
        assertFalse(contact.shouldBlock)
        assertEquals("Rehberde Kayıtlı", contact.reason)
    }

    @Test
    fun evaluate_blocksSpamCategoriesAndAllowsCleanNumbers() {
        val settings = FilterSettings()

        assertTrue(TrSpamEngine.evaluate("444 1 444", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0532 532 00 00", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0212 473 73 73", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0850 123 45 67", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0800 123 45 67", isContact = false, settings).shouldBlock)
        assertTrue(TrSpamEngine.evaluate("0212 912 34 56", isContact = false, settings).shouldBlock)

        val clean = TrSpamEngine.evaluate("0533 123 45 67", isContact = false, settings)
        assertFalse(clean.shouldBlock)
        assertEquals("Temiz", clean.reason)
    }

    @Test
    fun evaluate_appliesContactsOnlyForeignAndCustomRegex() {
        val contactsOnly = FilterSettings(contactsOnlyMode = true)
        assertTrue(TrSpamEngine.evaluate("0533 123 45 67", isContact = false, contactsOnly).shouldBlock)

        val foreignBlocked = FilterSettings(blockForeign = true)
        assertTrue(TrSpamEngine.evaluate("+44 20 7946 0958", isContact = false, foreignBlocked).shouldBlock)

        val customRegex = FilterSettings(customRegexList = setOf("^555123\\d{4}$"))
        assertTrue(TrSpamEngine.evaluate("0555 123 45 67", isContact = false, customRegex).shouldBlock)
    }
}