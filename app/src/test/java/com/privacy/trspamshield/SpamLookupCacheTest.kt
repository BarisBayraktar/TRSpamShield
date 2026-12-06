package com.privacy.trspamshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SpamLookupCacheTest {

    @Test
    fun hashKey_saltsPhoneNumbersAndNeverStoresPlaintext() {
        val salt1 = "0".repeat(64)
        val salt2 = "f".repeat(64)
        val hash1 = SpamLookupCache.hashKey("2129950645", salt1)
        val hash2 = SpamLookupCache.hashKey("2129950645", salt2)

        assertEquals(64, hash1.length)
        assertTrue(hash1.all { it in '0'..'9' || it in 'a'..'f' })
        assertNotEquals(hash1, hash2)
        assertFalse(hash1.contains("2129950645"))
    }

    @Test
    fun serializeAndDeserialize_roundTripsHashedEntriesAndRejectsPlaintextKeys() {
        val now = 1_700_000_000_000L
        val salt = "a".repeat(64)
        val spamHash = SpamLookupCache.hashKey("2129950645", salt)
        val cleanHash = SpamLookupCache.hashKey("5331234567", salt)
        val original = mapOf(
            spamHash to CachedLookupEntry(
                keyHash = spamHash,
                isSpam = true,
                reason = "Çevrimiçi Spam | NoSorgulama\nTehlikeli",
                checkedAtMillis = now
            ),
            cleanHash to CachedLookupEntry(
                keyHash = cleanHash,
                isSpam = false,
                reason = "Temiz (Çevrimiçi)",
                checkedAtMillis = now - 1_000L
            )
        )

        val serialized = SpamLookupCache.serialize(original)
        assertFalse(serialized.contains("2129950645"))
        assertFalse(serialized.contains("5331234567"))

        // Düz metin veya bozuk anahtarlı satırlar reddedilmelidir
        val withBadLines = "$serialized\n02129950645|1|$now|Plaintext\nnot-hex|0|$now|Bad"
        val restored = SpamLookupCache.deserialize(withBadLines)

        assertEquals(2, restored.size)
        assertTrue(restored[spamHash]!!.isSpam)
        assertEquals("Çevrimiçi Spam NoSorgulama Tehlikeli", restored[spamHash]!!.reason)
        assertFalse(restored[cleanHash]!!.isSpam)
        assertEquals("Temiz (Çevrimiçi)", restored[cleanHash]!!.reason)
    }

    @Test
    fun isFreshAndPruneAndBound_enforcesDifferentTtlsAndMaxSize() {
        val now = 1_700_000_000_000L
        val salt = "b".repeat(64)
        val h1 = SpamLookupCache.hashKey("2121111111", salt)
        val h2 = SpamLookupCache.hashKey("2122222222", salt)
        val h3 = SpamLookupCache.hashKey("5331111111", salt)
        val h4 = SpamLookupCache.hashKey("5332222222", salt)
        val h5 = SpamLookupCache.hashKey("5333333333", salt)

        val freshSpam = CachedLookupEntry(h1, true, "Spam", now - SpamLookupCache.SPAM_TTL_MS + 1_000L)
        val expiredSpam = CachedLookupEntry(h2, true, "Spam", now - SpamLookupCache.SPAM_TTL_MS - 1_000L)
        val freshClean = CachedLookupEntry(h3, false, "Temiz", now - SpamLookupCache.CLEAN_TTL_MS + 1_000L)
        val expiredClean = CachedLookupEntry(h4, false, "Temiz", now - SpamLookupCache.CLEAN_TTL_MS - 1_000L)
        val futureSkew = CachedLookupEntry(h5, false, "Temiz", now + 60_000L)

        assertTrue(freshSpam.isFresh(now))
        assertFalse(expiredSpam.isFresh(now))
        assertTrue(freshClean.isFresh(now))
        assertFalse(expiredClean.isFresh(now))
        assertFalse(futureSkew.isFresh(now))

        val entries = mapOf(
            h1 to freshSpam,
            h2 to expiredSpam,
            h3 to freshClean,
            h4 to expiredClean,
            h5 to futureSkew
        )

        val pruned = SpamLookupCache.pruneAndBound(entries, now, maxEntries = 10)
        assertEquals(setOf(h1, h3), pruned.keys)

        // Boyut sınırı yalnızca en yeni kayıtları tutmalıdır
        val bounded = SpamLookupCache.pruneAndBound(entries, now, maxEntries = 1)
        assertEquals(1, bounded.size)
        assertTrue(bounded.containsKey(h3))
    }
}
