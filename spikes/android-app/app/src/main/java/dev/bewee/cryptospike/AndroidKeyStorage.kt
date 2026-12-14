package dev.bewee.cryptospike

import android.os.Build
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Log
import androidx.biometric.BiometricPrompt
import androidx.biometric.BiometricManager
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import uniffi.mls_ffi.AndroidKeySlot
import uniffi.mls_ffi.AndroidKeyStorageBackend
import uniffi.mls_ffi.AndroidKeyStorageBridgeException
import java.io.File
import java.io.FileOutputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.Collections
import java.util.IdentityHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.security.keystore.UserNotAuthenticatedException
import javax.crypto.AEADBadTagException

internal enum class StorageStage(val code: String) {
    STORE_KEY("STORE_KEY"),
    STORE_CIPHER_INIT("STORE_CIPHER_INIT"),
    STORE_AUTH("STORE_AUTH"),
    STORE_AAD("STORE_AAD"),
    STORE_ENCRYPT("STORE_ENCRYPT"),
    STORE_RECORD_WRITE("STORE_RECORD_WRITE"),
    LOAD_RECORD_READ("LOAD_RECORD_READ"),
    LOAD_RECORD_FORMAT("LOAD_RECORD_FORMAT"),
    LOAD_CIPHER_INIT("LOAD_CIPHER_INIT"),
    LOAD_AUTH("LOAD_AUTH"),
    LOAD_AAD("LOAD_AAD"),
    LOAD_DECRYPT("LOAD_DECRYPT"),
    DELETE_CIPHER_INIT("DELETE_CIPHER_INIT"),
    DELETE_AUTH("DELETE_AUTH"),
    DELETE_AAD("DELETE_AAD"),
    DELETE_RECORD("DELETE_RECORD"),
}

/** Versioned, slot-bound cleartext header for the AES-GCM ciphertext envelope. */
internal object AndroidRecordEnvelope {
    const val IV_BYTES = 12
    const val TAG_BITS = 128
    const val TAG_BYTES = TAG_BITS / 8
    const val AAD_BYTES = 7
    const val HEADER_BYTES = AAD_BYTES + IV_BYTES
    const val MAX_RECORD_BYTES = 4096
    private const val VERSION_HIGH: Byte = 0
    private const val VERSION_LOW: Byte = 1
    private val MAGIC = byteArrayOf(0x42, 0x57, 0x41, 0x47) // BWAG

    fun aad(slot: AndroidKeySlot): ByteArray =
        MAGIC + byteArrayOf(VERSION_HIGH, VERSION_LOW, slot.toWireByte())

    fun header(slot: AndroidKeySlot, iv: ByteArray): ByteArray {
        require(iv.size == IV_BYTES) { "invalid IV width" }
        return aad(slot) + iv
    }

    fun isValidHeader(slot: AndroidKeySlot, record: ByteArray): Boolean =
        record.size in (HEADER_BYTES + TAG_BYTES)..MAX_RECORD_BYTES &&
            record.copyOfRange(0, AAD_BYTES).contentEquals(aad(slot))

    fun iv(record: ByteArray): ByteArray =
        record.copyOfRange(AAD_BYTES, HEADER_BYTES)

    fun ciphertext(record: ByteArray): ByteArray =
        record.copyOfRange(HEADER_BYTES, record.size)

    private fun AndroidKeySlot.toWireByte(): Byte = when (this) {
        AndroidKeySlot.USER_ROOT -> 1
        AndroidKeySlot.DEVICE_SIGNING -> 2
    }
}

/** Stable, non-secret diagnostics. Never include exception messages or bytes. */
internal object AndroidStorageDiagnostics {
    private const val MAX_CAUSES = 8

    internal data class KeystoreStatus(
        val numericErrorCode: Int,
        val errorCodeName: String,
        val retryPolicy: Int,
        val retryPolicyName: String,
        val systemError: Boolean,
        val transientFailure: Boolean,
        val requiresUserAuthentication: Boolean,
    ) {
        fun asSafeLogFields(): String =
            "errorCode=$numericErrorCode:$errorCodeName retryPolicy=$retryPolicy:$retryPolicyName " +
                "systemError=$systemError transient=$transientFailure authRequired=$requiresUserAuthentication"
    }

    internal data class ExceptionDiagnostics(
        val causeTypes: List<String>,
        val causeChainTruncated: Boolean,
        val keystoreStatuses: List<KeystoreStatus>,
    )

    fun failureCode(stage: StorageStage, error: Throwable): String {
        if (error is CipherInstanceMismatchException) return "AUTHENTICATED_CIPHER_INSTANCE_MISMATCH"
        if (findAndroidKeyStoreException(error) != null) return "KEYSTORE_OPERATION_FAILED"
        return when (error) {
            is MissingAuthenticatedCipherException -> "MISSING_AUTHENTICATED_CIPHER"
            is AuthenticationAbortedException -> "AUTH_CANCELLED_OR_LIFECYCLE_ABORT"
            is KeyPermanentlyInvalidatedException -> "KEY_INVALIDATED"
            is UserNotAuthenticatedException -> "AUTH_REQUIRED"
            is AndroidKeyStorageBridgeException.Unauthorized -> "AUTH_CANCELLED_OR_LIFECYCLE_ABORT"
            is AndroidKeyStorageBridgeException.NotFound -> "RECORD_NOT_FOUND"
            is AndroidKeyStorageBridgeException.Corrupted -> "RECORD_FORMAT_INVALID"
            is AndroidKeyStorageBridgeException.ProtectedDataRejected -> "PROTECTED_DATA_REJECTED"
            is AndroidKeyStorageBridgeException.Io -> "RECORD_IO_FAILED"
            is AndroidKeyStorageBridgeException.Unavailable -> "STORAGE_UNAVAILABLE"
            is AEADBadTagException -> "GCM_TAG_REJECTED"
            is java.io.FileNotFoundException -> "RECORD_NOT_FOUND"
            is java.io.IOException -> "RECORD_IO_FAILED"
            is GeneralSecurityException -> when (stage) {
                StorageStage.STORE_KEY -> "KEY_GENERATION_OR_LOOKUP_FAILED"
                StorageStage.STORE_CIPHER_INIT, StorageStage.LOAD_CIPHER_INIT,
                StorageStage.DELETE_CIPHER_INIT -> "CIPHER_INITIALIZATION_FAILED"
                StorageStage.STORE_ENCRYPT -> "GCM_ENCRYPT_FAILED"
                StorageStage.LOAD_DECRYPT -> "GCM_DECRYPT_FAILED"
                StorageStage.STORE_AUTH, StorageStage.LOAD_AUTH, StorageStage.DELETE_AUTH ->
                    "AUTHENTICATION_CRYPTO_OPERATION_FAILED"
                else -> "CRYPTO_OPERATION_FAILED"
            }
            else -> "UNEXPECTED_STORAGE_FAILURE"
        }
    }

    fun logFailure(
        operation: String,
        slot: AndroidKeySlot,
        stage: StorageStage,
        error: Throwable,
        overrideCode: String? = null,
    ) {
        Log.e("BeWeeKeyStorage", formatFailure(operation, slot, stage, error, overrideCode))
    }

    /** A testable, single-line projection containing class names and public error fields only. */
    internal fun formatFailure(
        operation: String,
        slot: AndroidKeySlot,
        stage: StorageStage,
        error: Throwable,
        overrideCode: String? = null,
    ): String {
        val details = inspectExceptionChain(error)
        val keystore = if (details.keystoreStatuses.isEmpty()) {
            "none"
        } else {
            details.keystoreStatuses.joinToString(";") { it.asSafeLogFields() }
        }
        return "code=${overrideCode ?: failureCode(stage, error)} operation=$operation slot=${slot.logLabel()} " +
            "stage=${stage.code} causeTypes=${details.causeTypes.joinToString(",", "[", "]")} " +
            "causeChainTruncated=${details.causeChainTruncated} keystore=[$keystore]"
    }

    internal fun inspectExceptionChain(
        error: Throwable,
        statusExtractor: (Throwable) -> KeystoreStatus? = ::readKeystoreStatusIfSupported,
    ): ExceptionDiagnostics {
        val causeTypes = mutableListOf<String>()
        val statuses = mutableListOf<KeystoreStatus>()
        val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = error
        while (current != null && causeTypes.size < MAX_CAUSES && visited.add(current)) {
            causeTypes += current.javaClass.name
            try {
                statusExtractor(current)?.let(statuses::add)
            } catch (_: Throwable) {
                // Diagnostics must never mask the original storage failure.
            }
            current = current.cause
        }
        return ExceptionDiagnostics(
            causeTypes = causeTypes,
            causeChainTruncated = current != null,
            keystoreStatuses = statuses,
        )
    }

    /** Translate only public Android error/status fields; never consult Throwable.message. */
    internal fun keystoreStatus(
        numericErrorCode: Int,
        retryPolicy: Int,
        systemError: Boolean,
        transientFailure: Boolean,
        requiresUserAuthentication: Boolean,
    ): KeystoreStatus = KeystoreStatus(
        numericErrorCode = numericErrorCode,
        errorCodeName = errorCodeName(numericErrorCode),
        retryPolicy = retryPolicy,
        retryPolicyName = retryPolicyName(retryPolicy),
        systemError = systemError,
        transientFailure = transientFailure,
        requiresUserAuthentication = requiresUserAuthentication,
    )

    private fun readKeystoreStatus(error: android.security.KeyStoreException): KeystoreStatus =
        keystoreStatus(
            numericErrorCode = error.numericErrorCode,
            retryPolicy = error.retryPolicy,
            systemError = error.isSystemError,
            transientFailure = error.isTransientFailure,
            requiresUserAuthentication = error.requiresUserAuthentication(),
        )

    private fun readKeystoreStatusIfSupported(error: Throwable): KeystoreStatus? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            error is android.security.KeyStoreException
        ) {
            readKeystoreStatus(error)
        } else {
            null
        }

    private fun findAndroidKeyStoreException(error: Throwable): android.security.KeyStoreException? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return null
        val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth < MAX_CAUSES && visited.add(current)) {
            if (current is android.security.KeyStoreException) return current
            current = current.cause
            depth++
        }
        return null
    }

    private fun errorCodeName(code: Int): String = when (code) {
        android.security.KeyStoreException.ERROR_OTHER -> "ERROR_OTHER"
        android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED -> "ERROR_USER_AUTHENTICATION_REQUIRED"
        android.security.KeyStoreException.ERROR_KEYSTORE_UNINITIALIZED -> "ERROR_KEYSTORE_UNINITIALIZED"
        android.security.KeyStoreException.ERROR_INTERNAL_SYSTEM_ERROR -> "ERROR_INTERNAL_SYSTEM_ERROR"
        android.security.KeyStoreException.ERROR_PERMISSION_DENIED -> "ERROR_PERMISSION_DENIED"
        android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST -> "ERROR_KEY_DOES_NOT_EXIST"
        android.security.KeyStoreException.ERROR_KEY_CORRUPTED -> "ERROR_KEY_CORRUPTED"
        android.security.KeyStoreException.ERROR_ID_ATTESTATION_FAILURE -> "ERROR_ID_ATTESTATION_FAILURE"
        android.security.KeyStoreException.ERROR_ATTESTATION_CHALLENGE_TOO_LARGE -> "ERROR_ATTESTATION_CHALLENGE_TOO_LARGE"
        android.security.KeyStoreException.ERROR_KEYMINT_FAILURE -> "ERROR_KEYMINT_FAILURE"
        android.security.KeyStoreException.ERROR_KEYSTORE_FAILURE -> "ERROR_KEYSTORE_FAILURE"
        android.security.KeyStoreException.ERROR_UNIMPLEMENTED -> "ERROR_UNIMPLEMENTED"
        android.security.KeyStoreException.ERROR_INCORRECT_USAGE -> "ERROR_INCORRECT_USAGE"
        android.security.KeyStoreException.ERROR_KEY_NOT_TEMPORALLY_VALID -> "ERROR_KEY_NOT_TEMPORALLY_VALID"
        android.security.KeyStoreException.ERROR_KEY_OPERATION_EXPIRED -> "ERROR_KEY_OPERATION_EXPIRED"
        android.security.KeyStoreException.ERROR_ATTESTATION_KEYS_UNAVAILABLE -> "ERROR_ATTESTATION_KEYS_UNAVAILABLE"
        else -> "UNKNOWN_ERROR_CODE"
    }

    private fun retryPolicyName(policy: Int): String = when (policy) {
        android.security.KeyStoreException.RETRY_NEVER -> "RETRY_NEVER"
        android.security.KeyStoreException.RETRY_WITH_EXPONENTIAL_BACKOFF -> "RETRY_WITH_EXPONENTIAL_BACKOFF"
        android.security.KeyStoreException.RETRY_WHEN_CONNECTIVITY_AVAILABLE -> "RETRY_WHEN_CONNECTIVITY_AVAILABLE"
        android.security.KeyStoreException.RETRY_AFTER_NEXT_REBOOT -> "RETRY_AFTER_NEXT_REBOOT"
        else -> "UNKNOWN_RETRY_POLICY"
    }

    fun mapFailure(error: Throwable, stage: StorageStage): AndroidKeyStorageBridgeException {
        if (error is AndroidKeyStorageBridgeException) return error
        if (error is MissingAuthenticatedCipherException) return AndroidKeyStorageBridgeException.Unavailable()
        if (error is AuthenticationAbortedException) return AndroidKeyStorageBridgeException.Unauthorized()
        return when (error) {
            is KeyPermanentlyInvalidatedException,
            is AEADBadTagException -> AndroidKeyStorageBridgeException.ProtectedDataRejected()
            is UserNotAuthenticatedException,
            is SecurityException -> AndroidKeyStorageBridgeException.Unauthorized()
            is java.io.FileNotFoundException -> AndroidKeyStorageBridgeException.NotFound()
            is java.io.IOException -> AndroidKeyStorageBridgeException.Io()
            is GeneralSecurityException -> when (stage) {
                StorageStage.LOAD_CIPHER_INIT, StorageStage.LOAD_DECRYPT ->
                    AndroidKeyStorageBridgeException.ProtectedDataRejected()
                else -> AndroidKeyStorageBridgeException.Unavailable()
            }
            else -> AndroidKeyStorageBridgeException.Unavailable()
        }
    }

    fun authenticatedCipherOrFail(cipher: Cipher?): Cipher =
        cipher ?: throw MissingAuthenticatedCipherException()

    private fun AndroidKeySlot.logLabel(): String = when (this) {
        AndroidKeySlot.USER_ROOT -> "root"
        AndroidKeySlot.DEVICE_SIGNING -> "device"
    }
}

internal class MissingAuthenticatedCipherException : GeneralSecurityException()
internal class AuthenticationAbortedException : SecurityException()
internal class CipherInstanceMismatchException : GeneralSecurityException()

/** Ensures AAD reaches an auth-per-use cipher only after its prompt succeeds. */
internal object AuthenticatedCipherLifecycle {
    fun <C : Any> authenticateThenSetAad(
        initializedCipher: C,
        aad: ByteArray,
        authenticate: (C) -> C,
        updateAad: (C, ByteArray) -> Unit,
        onAuthenticated: () -> Unit = {},
    ): C {
        val returnedCipher = authenticate(initializedCipher)
        if (returnedCipher !== initializedCipher) throw CipherInstanceMismatchException()
        onAuthenticated()
        updateAad(returnedCipher, aad)
        return returnedCipher
    }
}

/**
 * Android implementation of the UniFFI callback used by bewee-core's
 * KeyStorage adapter. AES wrapping keys remain in Android Keystore; key
 * records are authenticated AES-GCM envelopes in noBackupFilesDir.
 */
class AndroidKeyStorage(
    private val activity: FragmentActivity,
) : AndroidKeyStorageBackend {
    private val lock = Any()
    private val mainExecutor = ContextCompat.getMainExecutor(activity)
    private val keystore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    private val activePrompt = AtomicReference<BiometricPrompt?>(null)

    override fun storeSecret(slot: AndroidKeySlot, secret: ByteArray) {
        var stage = StorageStage.STORE_KEY
        try {
            synchronized(lock) {
                val record = recordFile(slot)
                val alias = alias(slot)
                val exists = keystore.containsAlias(alias)
                // A record without its original wrapping key is unrecoverable.
                // Never make a replacement key that would disguise data loss.
                if (record.exists() && !exists) rejected()
                val key = if (exists) existingKey(alias) else createKey(alias)
                stage = StorageStage.STORE_CIPHER_INIT
                val cipher = Cipher.getInstance(TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, key)
                }
                stage = StorageStage.STORE_AUTH
                val authenticatedCipher = AuthenticatedCipherLifecycle.authenticateThenSetAad(
                    initializedCipher = cipher,
                    aad = AndroidRecordEnvelope.aad(slot),
                    authenticate = { authenticate(slot, it) },
                    updateAad = { authorizedCipher, aad -> authorizedCipher.updateAAD(aad) },
                    onAuthenticated = { stage = StorageStage.STORE_AAD },
                )
                ensureActivityActive()
                val iv = authenticatedCipher.iv ?: rejected()
                if (iv.size != AndroidRecordEnvelope.IV_BYTES) rejected()
                val header = AndroidRecordEnvelope.header(slot, iv)
                stage = StorageStage.STORE_ENCRYPT
                val encrypted = authenticatedCipher.doFinal(secret)
                try {
                    ensureActivityActive()
                    stage = StorageStage.STORE_RECORD_WRITE
                    atomicReplace(record, header + encrypted)
                } finally {
                    encrypted.fill(0)
                }
            }
        } catch (error: Throwable) {
            throw reportFailure("store", slot, stage, error)
        } finally {
            // UniFFI supplies a Kotlin-owned copy. Clear it as soon as the
            // authenticated encryption operation completes or fails.
            secret.fill(0)
        }
    }

    override fun loadSecret(slot: AndroidKeySlot): ByteArray {
        var stage = StorageStage.LOAD_RECORD_READ
        return try {
            synchronized(lock) {
                val record = recordFile(slot)
                if (!record.isFile) missing()
                if (record.length() < AndroidRecordEnvelope.HEADER_BYTES + AndroidRecordEnvelope.TAG_BYTES ||
                    record.length() > AndroidRecordEnvelope.MAX_RECORD_BYTES
                ) corrupt()
                val bytes = record.readBytes()
                try {
                    stage = StorageStage.LOAD_RECORD_FORMAT
                    if (!AndroidRecordEnvelope.isValidHeader(slot, bytes)) corrupt()
                    val alias = alias(slot)
                    if (!keystore.containsAlias(alias)) rejected()
                    val iv = AndroidRecordEnvelope.iv(bytes)
                    val encrypted = AndroidRecordEnvelope.ciphertext(bytes)
                    try {
                        stage = StorageStage.LOAD_CIPHER_INIT
                        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
                            init(Cipher.DECRYPT_MODE, existingKey(alias), GCMParameterSpec(TAG_BITS, iv))
                        }
                        stage = StorageStage.LOAD_AUTH
                        val authenticatedCipher = AuthenticatedCipherLifecycle.authenticateThenSetAad(
                            initializedCipher = cipher,
                            aad = AndroidRecordEnvelope.aad(slot),
                            authenticate = { authenticate(slot, it) },
                            updateAad = { authorizedCipher, aad -> authorizedCipher.updateAAD(aad) },
                            onAuthenticated = { stage = StorageStage.LOAD_AAD },
                        )
                        stage = StorageStage.LOAD_DECRYPT
                        val plaintext = authenticatedCipher.doFinal(encrypted)
                        try {
                            ensureActivityActive()
                            plaintext
                        } catch (failure: Throwable) {
                            plaintext.fill(0)
                            throw failure
                        }
                    } finally {
                        iv.fill(0)
                        encrypted.fill(0)
                    }
                } finally {
                    bytes.fill(0)
                }
            }
        } catch (error: Throwable) {
            throw reportFailure("load", slot, stage, error)
        }
    }

    override fun deleteSecret(slot: AndroidKeySlot) {
        var stage = StorageStage.DELETE_CIPHER_INIT
        try {
            synchronized(lock) {
                val record = recordFile(slot)
                val alias = alias(slot)
                if (!record.exists() && !keystore.containsAlias(alias)) missing()
                if (!keystore.containsAlias(alias)) rejected()

                // Keystore alias deletion itself has no auth gate. Perform a
                // throwaway authenticated GCM operation first, then delete.
                val cipher = Cipher.getInstance(TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, existingKey(alias))
                }
                stage = StorageStage.DELETE_AUTH
                val authenticatedCipher = AuthenticatedCipherLifecycle.authenticateThenSetAad(
                    initializedCipher = cipher,
                    aad = AndroidRecordEnvelope.aad(slot),
                    authenticate = { authenticate(slot, it) },
                    updateAad = { authorizedCipher, aad -> authorizedCipher.updateAAD(aad) },
                    onAuthenticated = { stage = StorageStage.DELETE_AAD },
                )
                val dummy = byteArrayOf(0)
                val discarded = try {
                    authenticatedCipher.doFinal(dummy)
                } finally {
                    dummy.fill(0)
                }
                discarded.fill(0)
                ensureActivityActive()
                stage = StorageStage.DELETE_RECORD
                if (record.exists() && !record.delete()) ioFailure()
                keystore.deleteEntry(alias)
            }
        } catch (error: Throwable) {
            throw reportFailure("delete", slot, stage, error)
        }
    }

    /** Corrupts one encrypted test record; exposed only on this test app. */
    fun corruptRecordForTest(slot: AndroidKeySlot) {
        synchronized(lock) {
            atomicReplace(recordFile(slot), byteArrayOf(0x42, 0x41, 0x44, 0x21))
        }
    }

    /** Actual Keystore-reported security levels for the slots that exist. */
    fun securityLevelReport(): String = synchronized(lock) {
        listOf(AndroidKeySlot.USER_ROOT, AndroidKeySlot.DEVICE_SIGNING).joinToString("\n") { slot ->
            val keyAlias = alias(slot)
            if (!keystore.containsAlias(keyAlias)) {
                "${slot.displayName()}: not created"
            } else {
                "${slot.displayName()}: ${describeKeySecurity(keyAlias)}"
            }
        }
    }

    /** Wake any worker blocked on an authentication prompt during teardown. */
    fun cancelPendingAuthentication() {
        activePrompt.getAndSet(null)?.cancelAuthentication()
    }

    private fun authenticate(slot: AndroidKeySlot, cipher: Cipher): Cipher {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "synchronous Rust key storage must run off the Android UI thread"
        }

        val completed = CountDownLatch(1)
        val result = AtomicReference<Result<Cipher>?>(null)
        val promptRef = AtomicReference<BiometricPrompt?>(null)
        mainExecutor.execute {
            try {
                if (activity.isFinishing || activity.isDestroyed) {
                    result.set(Result.failure(AuthenticationAbortedException()))
                    completed.countDown()
                    return@execute
                }
                val prompt = BiometricPrompt(
                    activity,
                    mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(
                            authenticationResult: BiometricPrompt.AuthenticationResult,
                        ) {
                            result.set(
                                runCatching {
                                    AndroidStorageDiagnostics.authenticatedCipherOrFail(
                                        authenticationResult.cryptoObject?.cipher,
                                    )
                                },
                            )
                            completed.countDown()
                        }

                        override fun onAuthenticationError(code: Int, message: CharSequence) {
                            result.set(Result.failure(AuthenticationAbortedException()))
                            completed.countDown()
                        }
                    },
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Authorize BeWee key access")
                    .setSubtitle("${slot.displayName()} key operation")
                    .setConfirmationRequired(true)
                    .apply {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            setAllowedAuthenticators(
                                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                                    BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                            )
                        } else {
                            setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                            setNegativeButtonText("Cancel")
                        }
                    }
                    .build()
                promptRef.set(prompt)
                activePrompt.set(prompt)
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            } catch (failure: Throwable) {
                promptRef.get()?.cancelAuthentication()
                activePrompt.compareAndSet(promptRef.get(), null)
                result.set(Result.failure(failure))
                completed.countDown()
            }
        }

        try {
            if (!completed.await(AUTH_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                promptRef.get()?.cancelAuthentication()
                throw AndroidKeyStorageBridgeException.Unauthorized()
            }
            return result.get()?.getOrThrow() ?: throw AndroidKeyStorageBridgeException.Unauthorized()
        } catch (interrupted: InterruptedException) {
            promptRef.get()?.cancelAuthentication()
            Thread.currentThread().interrupt()
            throw AndroidKeyStorageBridgeException.Unauthorized()
        } finally {
            activePrompt.compareAndSet(promptRef.get(), null)
        }
    }

    private fun createKey(keyAlias: String): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
        } else {
            // -1 means authenticate for every use on API 26–29.
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun existingKey(keyAlias: String): SecretKey {
        if (!keystore.containsAlias(keyAlias)) rejected()
        return (keystore.getKey(keyAlias, null) as? SecretKey) ?: rejected()
    }

    private fun recordFile(slot: AndroidKeySlot): File = File(
        activity.noBackupFilesDir,
        when (slot) {
            AndroidKeySlot.USER_ROOT -> ROOT_FILE
            AndroidKeySlot.DEVICE_SIGNING -> DEVICE_FILE
        },
    )

    private fun alias(slot: AndroidKeySlot): String = when (slot) {
        AndroidKeySlot.USER_ROOT -> ROOT_ALIAS
        AndroidKeySlot.DEVICE_SIGNING -> DEVICE_ALIAS
    }

    private fun ensureActivityActive() {
        if (activity.isFinishing || activity.isDestroyed) {
            throw AndroidKeyStorageBridgeException.Unauthorized()
        }
    }

    private fun reportFailure(
        operation: String,
        slot: AndroidKeySlot,
        stage: StorageStage,
        error: Throwable,
    ): AndroidKeyStorageBridgeException {
        val root = generateSequence(error) { it.cause }.last()
        AndroidStorageDiagnostics.logFailure(operation, slot, stage, error)
        return AndroidStorageDiagnostics.mapFailure(root, stage)
    }

    private fun atomicReplace(destination: File, content: ByteArray) {
        val parent = destination.parentFile ?: ioFailure()
        if (!parent.exists() && !parent.mkdirs()) ioFailure()
        val temporary = File(parent, ".${destination.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(temporary).use { stream ->
                stream.write(content)
                stream.fd.sync()
            }
            // Same-directory atomic replacement is required. Fail closed if
            // this filesystem cannot honor ATOMIC_MOVE.
            java.nio.file.Files.move(
                temporary.toPath(),
                destination.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (failure: Throwable) {
            temporary.delete()
            throw failure
        } finally {
            content.fill(0)
        }
    }

    private fun describeKeySecurity(keyAlias: String): String {
        return try {
            val secretKey = existingKey(keyAlias)
            val factory = javax.crypto.SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox (reported by Keystore)"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE (reported by Keystore)"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software (reported by Keystore)"
                    else -> "unknown security level (${info.securityLevel})"
                }
            } else if (info.isInsideSecureHardware) {
                "hardware protected (API does not distinguish TEE/StrongBox)"
            } else {
                "software protected"
            }
        } catch (failure: Throwable) {
            "unavailable (${failure.javaClass.simpleName})"
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = AndroidRecordEnvelope.TAG_BITS
        private const val AUTH_TIMEOUT_SECONDS = 120L
        private const val ROOT_ALIAS = "bewee.identity.user-root.aes-gcm.v1"
        private const val DEVICE_ALIAS = "bewee.identity.device-signing.aes-gcm.v1"
        private const val ROOT_FILE = "identity-user-root.v1.enc"
        private const val DEVICE_FILE = "identity-device-signing.v1.enc"
        private fun AndroidKeySlot.displayName(): String = when (this) {
            AndroidKeySlot.USER_ROOT -> "User root"
            AndroidKeySlot.DEVICE_SIGNING -> "Device signing"
        }

        private fun missing(): Nothing = throw AndroidKeyStorageBridgeException.NotFound()
        private fun rejected(): Nothing = throw AndroidKeyStorageBridgeException.ProtectedDataRejected()
        private fun corrupt(): Nothing = throw AndroidKeyStorageBridgeException.Corrupted()
        private fun ioFailure(): Nothing = throw AndroidKeyStorageBridgeException.Io()
    }
}
