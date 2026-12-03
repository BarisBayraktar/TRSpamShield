package com.privacy.trspamshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsBackupTest {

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
              "customRegexList": ["^0212945.*", "[bozuk", "  "],
              "whitelist": ["0850 222 00 00", "Banka", ""]
            }
        """.trimIndent()

        val restored = SettingsBackup.importFromJson(partialJson).getOrThrow()
        assertTrue(restored.blockForeign)
        assertTrue(restored.blockAllOperators)
        assertFalse(restored.blockVoipCallCenters)
        assertEquals(setOf("^0212945.*"), restored.customRegexList)
        assertEquals(setOf("0850 222 00 00"), restored.whitelist)
    }

    @Test
    fun import_rejectsCorruptJsonUnsupportedVersionAndWrongTypes() {
        assertTrue(SettingsBackup.importFromJson("not json").isFailure)
        assertTrue(SettingsBackup.importFromJson("{}").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 99}""").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 1, "block0850": "evet"}""").isFailure)
        assertTrue(SettingsBackup.importFromJson("""{"schemaVersion": 1, "whitelist": "0850"}""").isFailure)
    }
}
