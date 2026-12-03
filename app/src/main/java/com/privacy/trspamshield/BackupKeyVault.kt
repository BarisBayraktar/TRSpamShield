package com.privacy.trspamshield

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 30 haneli yedek kurtarma anahtarını cihazdaki Android Keystore (AES-256-GCM) içinde
 * biyometrik / cihaz PIN doğrulaması arkasında saklar.
 *
 * Kasa dosyası (`tr_spam_shield_vault`) hiçbir yedekleme veya cihaz aktarımına dahil edilmez.
 */
object BackupKeyVault {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "trspamshield_backup_vault_v1"
    private const val VAULT_PREFS_NAME = "tr_spam_shield_vault"
    private const val KEY_WRAPPED_PASSPHRASE = "wrapped_passphrase"
    private const val KEY_WRAPPED_IV = "wrapped_iv"
    private const val KEY_USE_BIOMETRIC_BACKUP = "use_biometric_backup"
    private const val AUTH_VALIDITY_SECONDS = 15
    private const val GCM_TAG_BITS = 128

    fun allowedAuthenticators(): Int {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }
    }

    fun canAuthenticate(context: Context): Boolean {
        val status = BiometricManager.from(context).canAuthenticate(allowedAuthenticators())
        return status == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onCancel: () -> Unit = {},
        onError: (String) -> Unit
    ) {
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (
                        errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    ) {
                        onCancel()
                    } else {
                        onError(errString.toString())
                    }
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(allowedAuthenticators())
            .build()

        prompt.authenticate(promptInfo)
    }

    fun hasStoredPassphrase(context: Context): Boolean {
        val prefs = context.getSharedPreferences(VAULT_PREFS_NAME, Context.MODE_PRIVATE)
        return !prefs.getString(KEY_WRAPPED_PASSPHRASE, null).isNullOrBlank() &&
            !prefs.getString(KEY_WRAPPED_IV, null).isNullOrBlank()
    }

    fun isBiometricBackupEnabled(context: Context): Boolean {
        val prefs = context.getSharedPreferences(VAULT_PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_USE_BIOMETRIC_BACKUP, false)
    }

    fun setBiometricBackupEnabled(context: Context, enabled: Boolean) {
        val prefs = context.getSharedPreferences(VAULT_PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_USE_BIOMETRIC_BACKUP, enabled).apply()
    }

    fun loadPassphrase(context: Context): Result<String> {
        return runCatching {
            val prefs = context.getSharedPreferences(VAULT_PREFS_NAME, Context.MODE_PRIVATE)
            val wrappedB64 = prefs.getString(KEY_WRAPPED_PASSPHRASE, null)
                ?: throw IllegalStateException("Kayıtlı yedek anahtarı bulunamadı")
            val ivB64 = prefs.getString(KEY_WRAPPED_IV, null)
                ?: throw IllegalStateException("Kayıtlı yedek IV bulunamadı")

            val wrapped = Base64.decode(wrappedB64, Base64.NO_WRAP)
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val secretKey = getExistingSecretKey()
                ?: throw IllegalStateException("Keystore anahtarı bulunamadı")

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            try {
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            } catch (e: UserNotAuthenticatedException) {
                throw IllegalStateException("Biyometrik veya cihaz PIN doğrulaması gerekli", e)
            } catch (e: KeyPermanentlyInvalidatedException) {
                throw IllegalStateException("Cihaz kilidi değiştiği için kayıtlı anahtar geçersiz oldu", e)
            }

            cipher.updateAAD(KEY_ALIAS.toByteArray(Charsets.UTF_8))
            val plaintext = cipher.doFinal(wrapped)
            try {
                val passphrase = String(plaintext, Charsets.UTF_8)
                require(SettingsBackup.isValidPassphrase(passphrase)) {
                    "Kayıtlı yedek anahtarı geçersiz"
                }
                passphrase
            } finally {
                Arrays.fill(plaintext, 0.toByte())
            }
        }
    }

    fun savePassphrase(context: Context, passphrase: String): Result<Unit> {
        return runCatching {
            require(SettingsBackup.isValidPassphrase(passphrase)) {
                "Geçersiz 30 haneli yedek anahtarı"
            }
            val secretKey = getOrCreateSecretKey(recreateIfInvalid = true)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            try {
                cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            } catch (_: KeyPermanentlyInvalidatedException) {
                val freshKey = recreateSecretKey()
                cipher.init(Cipher.ENCRYPT_MODE, freshKey)
            }
            cipher.updateAAD(KEY_ALIAS.toByteArray(Charsets.UTF_8))

            val plaintext = passphrase.toByteArray(Charsets.UTF_8)
            val wrapped = try {
                cipher.doFinal(plaintext)
            } finally {
                Arrays.fill(plaintext, 0.toByte())
            }
            val iv = cipher.iv

            val prefs = context.getSharedPreferences(VAULT_PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit()
                .putString(KEY_WRAPPED_PASSPHRASE, Base64.encodeToString(wrapped, Base64.NO_WRAP))
                .putString(KEY_WRAPPED_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .apply()
        }
    }

    fun getOrCreatePassphrase(context: Context): Result<String> {
        if (hasStoredPassphrase(context)) {
            val loaded = loadPassphrase(context)
            if (loaded.isSuccess) return loaded
            // Cihaz kilidi/biyometrik sıfırlanıp Keystore anahtarı geçersizleştiyse yeni anahtar üret
            if (loaded.exceptionOrNull()?.cause !is KeyPermanentlyInvalidatedException) {
                return loaded
            }
        }
        val fresh = SettingsBackup.generatePassphrase()
        return savePassphrase(context, fresh).map { fresh }
    }

    private fun getExistingSecretKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return keyStore.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateSecretKey(recreateIfInvalid: Boolean): SecretKey {
        val existing = getExistingSecretKey()
        if (existing != null) return existing
        return if (recreateIfInvalid) recreateSecretKey() else createSecretKey()
    }

    private fun recreateSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }
        return createSecretKey()
    }

    private fun createSecretKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER
        )
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                AUTH_VALIDITY_SECONDS,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(AUTH_VALIDITY_SECONDS)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }
}
