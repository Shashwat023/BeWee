package dev.bewee.cryptospike

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs the Rust crypto spikes on an Android device/emulator through the
 * UniFFI-generated Kotlin bindings. Output is logged under tag "BeWeeSpike".
 */
@RunWith(AndroidJUnit4::class)
class CryptoSpikeTest {

    private fun timed(label: String, block: () -> String): String {
        val t0 = System.nanoTime()
        val out = block()
        val ms = (System.nanoTime() - t0) / 1_000_000.0
        Log.i("BeWeeSpike", "$label (%.1f ms):\n$out".format(ms))
        return out
    }

    @Test
    fun openmlsRoundtrip() {
        val out = timed("openmls roundtrip") { uniffi.mls_ffi.mlsRoundtrip() }
        assertTrue(out, out.startsWith("PASS"))
    }

    @Test
    fun openmlsScenario() {
        val out = timed("openmls scenario") { uniffi.mls_ffi.mlsScenario() }
        assertTrue(out, out.startsWith("ALL PASS"))
    }

    @Test
    fun vodozemacRoundtrip() {
        val out = timed("vodozemac roundtrip") { uniffi.olm_ffi.olmRoundtrip() }
        assertTrue(out, out.startsWith("PASS"))
    }

    @Test
    fun vodozemacScenario() {
        val out = timed("vodozemac scenario") { uniffi.olm_ffi.olmScenario() }
        assertTrue(out, out.startsWith("ALL PASS"))
    }
}
