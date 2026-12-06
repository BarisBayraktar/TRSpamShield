package com.privacy.trspamshield

import android.content.Context
import android.content.SharedPreferences
import java.security.MessageDigest
import java.security.SecureRandom

data class CachedLookupEntry(
    val keyHash: String,
    val isSpam: Boolean,
    val reason: String,
    val checkedAtMillis: Long
) {
    fun isFresh(nowMillis: Long): Boolean {
        val ttl = if (isSpam) SpamLookupCache.SPAM_TTL_MS else SpamLookupCache.CLEAN_TTL_MS
        val age = nowMillis - checkedAtMillis
        return age in 0..ttl
    }
}

/**
 * Çevrimiçi yedek sorgu sonuçlarını yalnızca cihaz içinde (`tr_spam_shield_cache`)
 * TTL ile önbellekler.
 *
 * Gizlilik: Telefon numaraları diskte düz metin olarak saklanmaz; her cihaz için
 * rastgele üretilen 256-bit tuz (salt) ile SHA-256 özetlenerek anahtarlanır.
 * Bu dosya bulut yedekleme ve cihaz aktarımına dahil edilmez.
 */
object SpamLookupCache {
    const val SPAM_TTL_MS: Long = 7L * 24L * 60L * 60L * 1000L   // 7 gün
    const val CLEAN_TTL_MS: Long = 24L * 60L * 60L * 1000L       // 24 saat
    const val MAX_CACHE_ENTRIES: Int = 500

    private const val CACHE_PREFS_NAME = "tr_spam_shield_cache"
    private const val KEY_ENTRIES = "lookup_cache_v2"
    private const val KEY_LEGACY_ENTRIES = "lookup_cache_v1"
    private const val KEY_DEVICE_SALT = "cache_salt_v1"
    private const val SALT_BYTES = 32
    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val cacheLock = Any()

    fun getFresh(
        context: Context,
        normalizedNumber: String,
        nowMillis: Long = System.currentTimeMillis()
    ): CachedLookupEntry? {
        if (normalizedNumber.isBlank()) return null
        synchronized(cacheLock) {
            val prefs = context.getSharedPreferences(CACHE_PREFS_NAME, Context.MODE_PRIVATE)
            clearLegacyPlaintextIfPresent(prefs)
            val salt = prefs.getString(KEY_DEVICE_SALT, null) ?: return null
            val keyHash = hashKey(normalizedNumber, salt)
            val entries = deserialize(prefs.getString(KEY_ENTRIES, "").orEmpty())
            val freshEntries = pruneAndBound(entries, nowMillis)
            if (freshEntries.size != entries.size) {
                prefs.edit().putString(KEY_ENTRIES, serialize(freshEntries)).apply()
            }
            return freshEntries[keyHash]
        }
    }

    fun put(
        context: Context,
        normalizedNumber: String,
        isSpam: Boolean,
        reason: String,
        nowMillis: Long = System.currentTimeMillis()
    ) {
        if (normalizedNumber.isBlank()) return
        synchronized(cacheLock) {
            val prefs = context.getSharedPreferences(CACHE_PREFS_NAME, Context.MODE_PRIVATE)
            clearLegacyPlaintextIfPresent(prefs)
            val salt = getOrCreateSalt(prefs)
            val keyHash = hashKey(normalizedNumber, salt)
            val entries = deserialize(prefs.getString(KEY_ENTRIES, "").orEmpty())
            val safeReason = TrSpamEngine.sanitizeLogField(reason)
                .ifEmpty { if (isSpam) "Çevrimiçi Spam" else "Temiz" }
            entries[keyHash] = CachedLookupEntry(
                keyHash = keyHash,
                isSpam = isSpam,
                reason = safeReason,
                checkedAtMillis = nowMillis
            )
            val pruned = pruneAndBound(entries, nowMillis)
            prefs.edit().putString(KEY_ENTRIES, serialize(pruned)).apply()
        }
    }

    fun remove(context: Context, normalizedNumber: String) {
        if (normalizedNumber.isBlank()) return
        synchronized(cacheLock) {
            val prefs = context.getSharedPreferences(CACHE_PREFS_NAME, Context.MODE_PRIVATE)
            clearLegacyPlaintextIfPresent(prefs)
            val salt = prefs.getString(KEY_DEVICE_SALT, null) ?: return
            val keyHash = hashKey(normalizedNumber, salt)
            val entries = deserialize(prefs.getString(KEY_ENTRIES, "").orEmpty())
            if (entries.remove(keyHash) != null) {
                prefs.edit().putString(KEY_ENTRIES, serialize(entries)).apply()
            }
        }
    }

    fun getFreshCount(
        context: Context,
        nowMillis: Long = System.currentTimeMillis()
    ): Int {
        synchronized(cacheLock) {
            val prefs = context.getSharedPreferences(CACHE_PREFS_NAME, Context.MODE_PRIVATE)
            clearLegacyPlaintextIfPresent(prefs)
            val entries = deserialize(prefs.getString(KEY_ENTRIES, "").orEmpty())
            val freshEntries = pruneAndBound(entries, nowMillis)
            if (freshEntries.size != entries.size) {
                prefs.edit().putString(KEY_ENTRIES, serialize(freshEntries)).apply()
            }
            return freshEntries.size
        }
    }

    fun clear(context: Context) {
        synchronized(cacheLock) {
            val prefs = context.getSharedPreferences(CACHE_PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit()
                .remove(KEY_ENTRIES)
                .remove(KEY_LEGACY_ENTRIES)
                .remove(KEY_DEVICE_SALT)
                .apply()
        }
    }

    internal fun hashKey(normalizedNumber: String, saltHex: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(saltHex.toByteArray(Charsets.UTF_8))
        digest.update(':'.code.toByte())
        digest.update(normalizedNumber.toByteArray(Charsets.UTF_8))
        return toHex(digest.digest())
    }

    internal fun serialize(entries: Map<String, CachedLookupEntry>): String {
        return entries.values
            .sortedByDescending { it.checkedAtMillis }
            .joinToString("\n") { entry ->
                val flag = if (entry.isSpam) "1" else "0"
                val safeHash = TrSpamEngine.sanitizeLogField(entry.keyHash)
                val safeReason = TrSpamEngine.sanitizeLogField(entry.reason)
                "$safeHash|$flag|${entry.checkedAtMillis}|$safeReason"
            }
    }

    internal fun deserialize(raw: String): LinkedHashMap<String, CachedLookupEntry> {
        val result = LinkedHashMap<String, CachedLookupEntry>()
        for (line in raw.lineSequence()) {
            if (line.isBlank()) continue
            val parts = line.split('|', limit = 4)
            if (parts.size < 4) continue
            val hash = parts[0].trim()
            val flag = parts[1].trim()
            val timestamp = parts[2].trim().toLongOrNull() ?: continue
            val reason = parts[3].trim()
            if (hash.length != 64 || !hash.all { it in '0'..'9' || it in 'a'..'f' }) continue
            if (flag != "0" && flag != "1") continue
            result[hash] = CachedLookupEntry(
                keyHash = hash,
                isSpam = flag == "1",
                reason = reason,
                checkedAtMillis = timestamp
            )
        }
        return result
    }

    internal fun pruneAndBound(
        entries: Map<String, CachedLookupEntry>,
        nowMillis: Long,
        maxEntries: Int = MAX_CACHE_ENTRIES
    ): LinkedHashMap<String, CachedLookupEntry> {
        val fresh = entries.values
            .filter { it.isFresh(nowMillis) }
            .sortedByDescending { it.checkedAtMillis }
            .take(maxEntries)
        val result = LinkedHashMap<String, CachedLookupEntry>(fresh.size)
        for (entry in fresh) {
            result[entry.keyHash] = entry
        }
        return result
    }

    private fun clearLegacyPlaintextIfPresent(prefs: SharedPreferences) {
        if (prefs.contains(KEY_LEGACY_ENTRIES)) {
            prefs.edit().remove(KEY_LEGACY_ENTRIES).apply()
        }
    }

    private fun getOrCreateSalt(prefs: SharedPreferences): String {
        val existing = prefs.getString(KEY_DEVICE_SALT, null)
        if (!existing.isNullOrBlank() && existing.length == SALT_BYTES * 2) {
            return existing
        }
        val bytes = ByteArray(SALT_BYTES)
        SecureRandom().nextBytes(bytes)
        val hex = toHex(bytes)
        prefs.edit().putString(KEY_DEVICE_SALT, hex).apply()
        return hex
    }

    private fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }
}
