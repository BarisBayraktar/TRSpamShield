package com.privacy.trspamshield

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.TelecomManager
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

class SpamCallScreeningService : CallScreeningService() {

    private val screeningExecutor = Executors.newFixedThreadPool(2)

    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(callDetails, allowResponse())
            return
        }

        if (screeningExecutor.isShutdown) {
            respondToCall(callDetails, allowResponse())
            return
        }

        try {
            screeningExecutor.execute {
                val response = try {
                    screenIncomingCall(callDetails)
                } catch (_: Exception) {
                    allowResponse()
                }
                respondToCall(callDetails, response)
            }
        } catch (_: RejectedExecutionException) {
            respondToCall(callDetails, allowResponse())
        }
    }

    override fun onDestroy() {
        screeningExecutor.shutdown()
        super.onDestroy()
    }

    private fun allowResponse(): CallResponse {
        return CallResponse.Builder()
            .setDisallowCall(false)
            .setRejectCall(false)
            .build()
    }

    private fun screenIncomingCall(callDetails: Call.Details): CallResponse {
        // RFC 3966 tel: URI parametrelerini (;phone-context=... vb.) temizle
        val rawNumber = callDetails.handle?.schemeSpecificPart
            ?.substringBefore(';')
            ?.trim()
        val isHiddenPresentation =
            callDetails.handlePresentation != TelecomManager.PRESENTATION_ALLOWED
        val settings = TrSpamEngine.loadSettings(applicationContext)
        val hasContactsPermission = hasContactsPermission()

        // Rehber izni yoksa "Sadece Rehber Modu" tüm kayıtlı kişileri yanlışlıkla engellemesin diye devre dışı bırakılır.
        val effectiveSettings = if (settings.contactsOnlyMode && !hasContactsPermission) {
            settings.copy(contactsOnlyMode = false)
        } else {
            settings
        }

        val isContact = if (
            hasContactsPermission &&
            (effectiveSettings.allowContacts ||
                effectiveSettings.contactsOnlyMode ||
                effectiveSettings.onlineLookupEnabled) &&
            !isHiddenPresentation &&
            !rawNumber.isNullOrBlank()
        ) {
            isNumberInContacts(rawNumber)
        } else {
            false
        }

        val localDecision = TrSpamEngine.evaluate(
            rawNumber = rawNumber,
            isContact = isContact,
            settings = effectiveSettings,
            isHiddenPresentation = isHiddenPresentation
        )

        val finalDecision = if (
            !localDecision.shouldBlock &&
            !localDecision.isDefinitive &&
            !isContact &&
            effectiveSettings.onlineLookupEnabled &&
            !isHiddenPresentation &&
            !rawNumber.isNullOrBlank()
        ) {
            evaluateWithCacheAndOnlineFallback(rawNumber, effectiveSettings)
        } else {
            localDecision
        }

        return if (finalDecision.shouldBlock) {
            val displayNumber = if (isHiddenPresentation || rawNumber.isNullOrBlank()) {
                "Gizli Numara"
            } else {
                rawNumber
            }
            TrSpamEngine.logBlockedCall(
                applicationContext,
                displayNumber,
                finalDecision.reason
            )
            CallResponse.Builder()
                .setDisallowCall(true)
                .setRejectCall(true)
                .setSkipNotification(true)
                .setSkipCallLog(false)
                .build()
        } else {
            allowResponse()
        }
    }

    private fun evaluateWithCacheAndOnlineFallback(
        rawNumber: String,
        settings: FilterSettings
    ): Decision {
        if (OnlineSpamLookup.formatTrQueryNumber(rawNumber) == null) {
            return Decision(false, "Temiz")
        }
        val normalized = TrSpamEngine.normalizeTrNumber(rawNumber)
        if (normalized.isEmpty()) {
            return Decision(false, "Temiz")
        }

        // 1. Önce cihaz içi TTL önbelleğini kontrol et (anında, ağ trafiği sıfır)
        val cached = SpamLookupCache.getFresh(applicationContext, normalized)
        if (cached != null) {
            return if (cached.isSpam) {
                Decision(true, "Önbellek — ${cached.reason}")
            } else {
                Decision(false, "Temiz (Önbellek)")
            }
        }

        // 2. Önbellekte yoksa paralel çevrimiçi yedek sorgu (<= 2.5 sn, fail-open)
        val lookupResult = OnlineSpamLookup.lookup(
            rawNumber = rawNumber,
            settings = settings,
            totalTimeoutMs = OnlineSpamLookup.DEFAULT_TOTAL_TIMEOUT_MS,
            earlyExitOnSpam = true
        )

        if (lookupResult.isSpam) {
            SpamLookupCache.put(
                context = applicationContext,
                normalizedNumber = normalized,
                isSpam = true,
                reason = lookupResult.reason
            )
            return Decision(true, lookupResult.reason)
        }

        if (lookupResult.hasConclusiveSource) {
            SpamLookupCache.put(
                context = applicationContext,
                normalizedNumber = normalized,
                isSpam = false,
                reason = lookupResult.reason
            )
        }
        return Decision(false, lookupResult.reason)
    }

    private fun hasContactsPermission(): Boolean {
        return ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.READ_CONTACTS
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun isNumberInContacts(phoneNumber: String): Boolean {
        val uri = Uri.withAppendedPath(
            ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
            Uri.encode(phoneNumber)
        )
        return try {
            contentResolver.query(
                uri,
                arrayOf(ContactsContract.PhoneLookup._ID),
                null,
                null,
                null
            )?.use { cursor ->
                cursor.moveToFirst()
            } ?: false
        } catch (_: Exception) {
            false
        }
    }
}
