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

class SpamCallScreeningService : CallScreeningService() {

    private val screeningExecutor = Executors.newSingleThreadExecutor()

    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        screeningExecutor.execute {
            val response = try {
                screenIncomingCall(callDetails)
            } catch (_: Exception) {
                CallResponse.Builder()
                    .setDisallowCall(false)
                    .setRejectCall(false)
                    .build()
            }
            respondToCall(callDetails, response)
        }
    }

    override fun onDestroy() {
        screeningExecutor.shutdown()
        super.onDestroy()
    }

    private fun screenIncomingCall(callDetails: Call.Details): CallResponse {
        val rawNumber = callDetails.handle?.schemeSpecificPart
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
            (effectiveSettings.allowContacts || effectiveSettings.contactsOnlyMode) &&
            !isHiddenPresentation &&
            !rawNumber.isNullOrBlank()
        ) {
            isNumberInContacts(rawNumber)
        } else {
            false
        }

        val decision = TrSpamEngine.evaluate(
            rawNumber = rawNumber,
            isContact = isContact,
            settings = effectiveSettings,
            isHiddenPresentation = isHiddenPresentation
        )

        return if (decision.shouldBlock) {
            val displayNumber = if (isHiddenPresentation || rawNumber.isNullOrBlank()) {
                "Gizli Numara"
            } else {
                rawNumber
            }
            TrSpamEngine.logBlockedCall(
                applicationContext,
                displayNumber,
                decision.reason
            )
            CallResponse.Builder()
                .setDisallowCall(true)
                .setRejectCall(true)
                .setSkipNotification(true)
                .setSkipCallLog(false)
                .build()
        } else {
            CallResponse.Builder()
                .setDisallowCall(false)
                .setRejectCall(false)
                .build()
        }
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
