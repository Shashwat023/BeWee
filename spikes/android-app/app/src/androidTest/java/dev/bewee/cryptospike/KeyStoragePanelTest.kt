package dev.bewee.cryptospike

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.security.GeneralSecurityException
import java.security.ProviderException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/** Verifies the storage panel is present without invoking protected operations. */
@RunWith(AndroidJUnit4::class)
class KeyStoragePanelTest {

    @Test
    fun panelKeepsOpenMlsFlowAndExposesIndependentStorageActions() {
        val labels = mutableListOf<String>()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                fun collect(view: View) {
                    if (view is Button) labels += view.text.toString()
                    if (view is ViewGroup) {
                        for (index in 0 until view.childCount) collect(view.getChildAt(index))
                    }
                }
                collect(activity.window.decorView)
            }
        }

        assertTrue("OpenMLS test button is preserved", labels.contains("Run OpenMLS tests"))
        assertTrue("root and device slots can be exercised independently", labels.contains("Load root slot only") && labels.contains("Load device slot only"))
        assertTrue("corruption and deletion checks are available", labels.contains("Corrupt root record (test only)") && labels.contains("Delete both test key slots"))
    }

    @Test
    fun recordEnvelopeRoundTripsWithRustRootRecordFormat() {
        val rootRecord = byteArrayOf(0x42, 0x57, 0x52, 0x4b, 0, 1) + ByteArray(32) { it.toByte() }
        assertEquals("Rust root record is BWRK/version 1/32-byte seed", 38, rootRecord.size)

        val keyGenerator = KeyGenerator.getInstance("AES")
        keyGenerator.init(256)
        val key = keyGenerator.generateKey()
        val iv = ByteArray(AndroidRecordEnvelope.IV_BYTES) { (it + 1).toByte() }
        val slot = uniffi.mls_ffi.AndroidKeySlot.USER_ROOT
        val encrypt = Cipher.getInstance("AES/GCM/NoPadding")
        encrypt.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(AndroidRecordEnvelope.TAG_BITS, iv))
        encrypt.updateAAD(AndroidRecordEnvelope.aad(slot))
        val record = AndroidRecordEnvelope.header(slot, iv) + encrypt.doFinal(rootRecord)

        assertTrue(AndroidRecordEnvelope.isValidHeader(slot, record))
        assertFalse(AndroidRecordEnvelope.isValidHeader(uniffi.mls_ffi.AndroidKeySlot.DEVICE_SIGNING, record))
        val decrypt = Cipher.getInstance("AES/GCM/NoPadding")
        decrypt.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(AndroidRecordEnvelope.TAG_BITS, AndroidRecordEnvelope.iv(record)),
        )
        decrypt.updateAAD(AndroidRecordEnvelope.aad(slot))
        assertTrue(rootRecord.contentEquals(decrypt.doFinal(AndroidRecordEnvelope.ciphertext(record))))
    }

    @Test
    fun envelopeRejectsChangedVersionSlotAndAuthenticationTag() {
        val keyGenerator = KeyGenerator.getInstance("AES")
        keyGenerator.init(256)
        val key = keyGenerator.generateKey()
        val iv = ByteArray(AndroidRecordEnvelope.IV_BYTES) { (it + 11).toByte() }
        val slot = uniffi.mls_ffi.AndroidKeySlot.USER_ROOT
        val encrypt = Cipher.getInstance("AES/GCM/NoPadding")
        encrypt.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(AndroidRecordEnvelope.TAG_BITS, iv))
        encrypt.updateAAD(AndroidRecordEnvelope.aad(slot))
        val good = AndroidRecordEnvelope.header(slot, iv) + encrypt.doFinal(byteArrayOf(1, 2, 3))

        val badVersion = good.copyOf().also { it[5] = 2 }
        assertFalse(AndroidRecordEnvelope.isValidHeader(slot, badVersion))
        val badSlot = good.copyOf().also { it[6] = 2 }
        assertFalse(AndroidRecordEnvelope.isValidHeader(slot, badSlot))
        val badTag = good.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        val decrypt = Cipher.getInstance("AES/GCM/NoPadding")
        decrypt.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(AndroidRecordEnvelope.TAG_BITS, AndroidRecordEnvelope.iv(badTag)),
        )
        decrypt.updateAAD(AndroidRecordEnvelope.aad(slot))
        try {
            decrypt.doFinal(AndroidRecordEnvelope.ciphertext(badTag))
            fail("tampered GCM tag must not decrypt")
        } catch (_: AEADBadTagException) {
            // Expected: authenticated decryption fails closed.
        }
    }

    @Test
    fun missingBiometricCryptoObjectIsNotReportedAsRecordDecryptFailure() {
        try {
            AndroidStorageDiagnostics.authenticatedCipherOrFail(null)
            fail("missing CryptoObject cipher must fail closed")
        } catch (error: GeneralSecurityException) {
            assertEquals("MISSING_AUTHENTICATED_CIPHER", AndroidStorageDiagnostics.failureCode(StorageStage.LOAD_AUTH, error))
        }
        assertEquals(
            "AUTH_CANCELLED_OR_LIFECYCLE_ABORT",
            AndroidStorageDiagnostics.failureCode(StorageStage.STORE_AUTH, AuthenticationAbortedException()),
        )
    }

    @Test
    fun storeSideCryptoFailureIsNotMisclassifiedAsRecordOpenFailure() {
        val error = GeneralSecurityException()
        assertEquals(
            "AUTHENTICATION_CRYPTO_OPERATION_FAILED",
            AndroidStorageDiagnostics.failureCode(StorageStage.STORE_AUTH, error),
        )
        assertTrue(
            "store crypto failure maps to unavailable, not protected-data rejection",
            AndroidStorageDiagnostics.mapFailure(error, StorageStage.STORE_AUTH)
                is uniffi.mls_ffi.AndroidKeyStorageBridgeException.Unavailable,
        )
    }

    @Test
    fun exceptionInspectionListsNestedCauseTypesInOrder() {
        val root = IllegalStateException("sensitive root message")
        val middle = GeneralSecurityException("sensitive middle message", root)
        val outer = ProviderException("sensitive outer message", middle)

        val details = AndroidStorageDiagnostics.inspectExceptionChain(outer)

        assertEquals(
            listOf(
                ProviderException::class.java.name,
                GeneralSecurityException::class.java.name,
                IllegalStateException::class.java.name,
            ),
            details.causeTypes,
        )
        assertFalse(details.causeChainTruncated)
    }

    @Test
    fun keystorePublicStatusFieldsAreNamedAndRetained() {
        val status = AndroidStorageDiagnostics.keystoreStatus(
            numericErrorCode = android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED,
            retryPolicy = android.security.KeyStoreException.RETRY_NEVER,
            systemError = false,
            transientFailure = false,
            requiresUserAuthentication = true,
        )

        assertEquals("ERROR_USER_AUTHENTICATION_REQUIRED", status.errorCodeName)
        assertEquals("RETRY_NEVER", status.retryPolicyName)
        assertTrue(status.asSafeLogFields().contains("errorCode=2:ERROR_USER_AUTHENTICATION_REQUIRED"))
        assertTrue(status.asSafeLogFields().contains("authRequired=true"))
    }

    @Test
    fun nestedKeystoreStatusIsCollectedAlongsideEveryCauseType() {
        class SimulatedKeystoreFailure : Exception("message must not escape diagnostics")
        val inner = SimulatedKeystoreFailure()
        val outer = ProviderException("outer private message", inner)
        val expected = AndroidStorageDiagnostics.keystoreStatus(
            numericErrorCode = android.security.KeyStoreException.ERROR_KEY_OPERATION_EXPIRED,
            retryPolicy = android.security.KeyStoreException.RETRY_WITH_EXPONENTIAL_BACKOFF,
            systemError = true,
            transientFailure = true,
            requiresUserAuthentication = false,
        )

        val details = AndroidStorageDiagnostics.inspectExceptionChain(outer) { current ->
            if (current is SimulatedKeystoreFailure) expected else null
        }

        assertEquals(2, details.causeTypes.size)
        assertEquals(listOf(expected), details.keystoreStatuses)
        assertTrue(details.keystoreStatuses.single().asSafeLogFields().contains("ERROR_KEY_OPERATION_EXPIRED"))
    }

    @Test
    fun unknownKeystoreErrorAndRetryCodesRemainExplicitlyUnknown() {
        val status = AndroidStorageDiagnostics.keystoreStatus(
            numericErrorCode = 987654,
            retryPolicy = 987655,
            systemError = true,
            transientFailure = true,
            requiresUserAuthentication = false,
        )

        assertEquals("UNKNOWN_ERROR_CODE", status.errorCodeName)
        assertEquals("UNKNOWN_RETRY_POLICY", status.retryPolicyName)
        assertTrue(status.asSafeLogFields().contains("errorCode=987654:UNKNOWN_ERROR_CODE"))
        assertTrue(status.asSafeLogFields().contains("retryPolicy=987655:UNKNOWN_RETRY_POLICY"))
    }

    @Test
    fun diagnosticFormattingExcludesMessagesAndStackTraces() {
        val secretLikeText = "DO_NOT_LOG_private_material"
        val error = ProviderException(secretLikeText, IllegalStateException(secretLikeText))

        val line = AndroidStorageDiagnostics.formatFailure(
            operation = "store",
            slot = uniffi.mls_ffi.AndroidKeySlot.USER_ROOT,
            stage = StorageStage.STORE_ENCRYPT,
            error = error,
        )

        assertTrue(line.contains("java.security.ProviderException"))
        assertTrue(line.contains("java.lang.IllegalStateException"))
        assertFalse(line.contains(secretLikeText))
        assertFalse(line.contains("\n"))
    }

    @Test
    fun exceptionCauseCollectionIsBounded() {
        var error: Throwable = IllegalStateException("leaf")
        repeat(12) { error = GeneralSecurityException("wrapper", error) }

        val details = AndroidStorageDiagnostics.inspectExceptionChain(error)

        assertEquals(8, details.causeTypes.size)
        assertTrue(details.causeChainTruncated)
    }

    @Test
    fun authenticatedCipherLifecycleOrdersPromptBeforeAadAndDoFinal() {
        val cipher = FakeAuthGatedCipher()
        val aad = byteArrayOf(7, 8, 9)

        val returnedCipher = AuthenticatedCipherLifecycle.authenticateThenSetAad(
            initializedCipher = cipher,
            aad = aad,
            authenticate = { supplied ->
                assertSame("CryptoObject must wrap the initialized cipher", cipher, supplied)
                supplied.promptAndReturnAuthenticatedCipher()
            },
            updateAad = { supplied, suppliedAad ->
                assertSame("AAD must be applied to the returned cipher", cipher, supplied)
                supplied.updateAad(suppliedAad)
            },
            onAuthenticated = { cipher.events += "returnedCipher" },
        )
        assertSame("the authenticated cipher instance must be preserved", cipher, returnedCipher)
        returnedCipher.doFinal()

        assertEquals(
            listOf("cipherInit", "promptSuccess", "returnedCipher", "updateAAD", "doFinal"),
            cipher.events,
        )
    }

    @Test
    fun preAuthenticationAadReproducesCachedKeystoreFailureButCorrectOrderSucceeds() {
        val oldOrder = FakeAuthGatedCipher()
        oldOrder.updateAad(byteArrayOf(1))
        oldOrder.promptAndReturnAuthenticatedCipher()
        try {
            oldOrder.doFinal()
            fail("pre-auth AAD must reproduce the cached authentication failure")
        } catch (error: javax.crypto.IllegalBlockSizeException) {
            assertTrue(error.cause is FakeAuthenticationRequiredException)
        }
        assertEquals(
            listOf("cipherInit", "updateAAD", "promptSuccess", "doFinal"),
            oldOrder.events,
        )

        val correctedOrder = FakeAuthGatedCipher()
        val returnedCipher = AuthenticatedCipherLifecycle.authenticateThenSetAad(
            initializedCipher = correctedOrder,
            aad = byteArrayOf(1),
            authenticate = { it.promptAndReturnAuthenticatedCipher() },
            updateAad = { cipher, aad -> cipher.updateAad(aad) },
        )
        assertSame(correctedOrder, returnedCipher)
        returnedCipher.doFinal()
        assertEquals(
            listOf("cipherInit", "promptSuccess", "updateAAD", "doFinal"),
            correctedOrder.events,
        )
    }

    @Test
    fun replacementCipherFailsClosedBeforeApplyingAad() {
        val initializedCipher = FakeAuthGatedCipher()
        val replacementCipher = FakeAuthGatedCipher()
        try {
            AuthenticatedCipherLifecycle.authenticateThenSetAad(
                initializedCipher = initializedCipher,
                aad = byteArrayOf(1),
                authenticate = { replacementCipher.promptAndReturnAuthenticatedCipher() },
                updateAad = { cipher, aad -> cipher.updateAad(aad) },
            )
            fail("replaced cipher must be rejected")
        } catch (_: CipherInstanceMismatchException) {
            // Fail closed before the replacement operation receives AAD.
        }
        assertEquals(listOf("cipherInit"), initializedCipher.events)
        assertEquals(listOf("cipherInit", "promptSuccess"), replacementCipher.events)
    }

    private class FakeAuthenticationRequiredException : Exception()

    /** Models Keystore's cached auth error: updateAAD can fail before the prompt, then doFinal reports it. */
    private class FakeAuthGatedCipher {
        val events = mutableListOf("cipherInit")
        private var authenticated = false
        private var cachedFailure: Throwable? = null

        fun promptAndReturnAuthenticatedCipher(): FakeAuthGatedCipher {
            events += "promptSuccess"
            authenticated = true
            return this
        }

        fun updateAad(@Suppress("UNUSED_PARAMETER") aad: ByteArray) {
            events += "updateAAD"
            if (!authenticated) cachedFailure = FakeAuthenticationRequiredException()
        }

        fun doFinal() {
            events += "doFinal"
            cachedFailure?.let { cause ->
                throw javax.crypto.IllegalBlockSizeException().also { it.initCause(cause) }
            }
            check(authenticated) { "cipher must be authorized before finalization" }
        }
    }
}
