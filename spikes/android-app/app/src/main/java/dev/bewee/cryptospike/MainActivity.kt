package dev.bewee.cryptospike

import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.fragment.app.FragmentActivity

/**
 * On-device test screen for the OpenMLS spike and local identity storage.
 *
 * Tap "Run OpenMLS tests": runs the round-trip and the full multi-device
 * scenario (enrol 2nd device, offline catch-up, revocation, concurrent
 * commits, ...) through the UniFFI-generated Kotlin bindings, then shows the
 * device's CPU architecture, timings and every step with PASS/FAIL.
 * OpenMLS results are written to logcat under "BeWeeSpike"; key-storage
 * results use "BeWeeKeyStorage". Private key bytes are never displayed/logged.
 */
class MainActivity : FragmentActivity() {

    private lateinit var output: TextView
    private lateinit var keyStorage: AndroidKeyStorage
    private val actionButtons = mutableListOf<Button>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        keyStorage = AndroidKeyStorage(this)
        output = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setTextIsSelectable(true)
            text = deviceInfo() + "\n\nChoose an OpenMLS test or a local key-storage action."
        }
        val scroll = ScrollView(this).apply { addView(output) }
        val controls = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        addAction(controls, "Run OpenMLS tests") { runTests() }
        addAction(controls, "Create and store test identity") {
            runStorageAction("Create/store keys") {
                uniffi.mls_ffi.identityStorageCreateAndStore(keyStorage)
            }
        }
        addAction(controls, "Load and verify both key slots") {
            runStorageAction("Load/verify both slots") {
                uniffi.mls_ffi.identityStorageLoadAndVerify(keyStorage)
            }
        }
        addAction(controls, "Load root slot only") {
            runStorageAction("Load root slot") {
                uniffi.mls_ffi.identityStorageLoadRoot(keyStorage)
            }
        }
        addAction(controls, "Load device slot only") {
            runStorageAction("Load device slot") {
                uniffi.mls_ffi.identityStorageLoadDevice(keyStorage)
            }
        }
        addAction(controls, "Corrupt root record (test only)") {
            runStorageAction("Corrupt root record") {
                keyStorage.corruptRecordForTest(uniffi.mls_ffi.AndroidKeySlot.USER_ROOT)
                "PASS root ciphertext record corrupted. Use ‘Load root slot only’ to check fail-closed behavior."
            }
        }
        addAction(controls, "Delete both test key slots") {
            runStorageAction("Delete test keys") {
                uniffi.mls_ffi.identityStorageDelete(keyStorage)
            }
        }
        addAction(controls, "Report Keystore security levels") {
            runStorageAction("Keystore security levels") { keyStorage.securityLevelReport() }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 24, 24, 24)
            addView(controls, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                gravity = Gravity.CENTER_HORIZONTAL
            })
            addView(scroll, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        }
        // Android 15 draws edge-to-edge: keep the content out of the system bars.
        root.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars())
            v.setPadding(24 + bars.left, 24 + bars.top, 24 + bars.right, 24 + bars.bottom)
            insets
        }
        setContentView(root)
    }

    private fun deviceInfo(): String =
        "Device: ${Build.MANUFACTURER} ${Build.MODEL}\n" +
            "Android: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})\n" +
            "Supported ABIs: ${Build.SUPPORTED_ABIS.joinToString()}\n" +
            "Process arch (os.arch): ${System.getProperty("os.arch")}\n" +
            "Emulator: ${isProbablyEmulator()}"

    private fun isProbablyEmulator(): Boolean =
        Build.FINGERPRINT.contains("generic") || Build.HARDWARE.contains("ranchu") ||
            Build.HARDWARE.contains("goldfish") || Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("sdk_gphone")

    private fun addAction(parent: LinearLayout, title: String, action: () -> Unit) {
        val button = Button(this).apply {
            text = title
            setOnClickListener { action() }
        }
        actionButtons += button
        parent.addView(button, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
    }

    private fun beginAction(title: String) {
        actionButtons.forEach { it.isEnabled = false }
        output.setTextColor(Color.GRAY)
        output.text = deviceInfo() + "\n\n$title running…"
    }

    private fun finishAction(text: String, success: Boolean) {
        if (isFinishing || isDestroyed) return
        output.text = text
        output.setTextColor(if (success) Color.rgb(0, 128, 0) else Color.RED)
        actionButtons.forEach { it.isEnabled = true }
    }

    private fun runStorageAction(title: String, action: () -> String) {
        beginAction(title)
        Thread {
            val result = try {
                action()
            } catch (error: Throwable) {
                "FAIL storage operation: ${error.message ?: error.javaClass.simpleName}"
            }
            Log.i("BeWeeKeyStorage", "$title\n$result")
            runOnUiThread {
                finishAction(
                    deviceInfo() + "\n\n$result\n\n" + keyStorage.securityLevelReport(),
                    result.startsWith("PASS"),
                )
            }
        }.start()
    }

    private fun runTests() {
        beginAction("OpenMLS tests")
        Thread {
            val info = deviceInfo()
            val sb = StringBuilder(info).append("\n\n")
            var allOk = true

            fun section(label: String, block: () -> String, expectPrefix: String) {
                val t0 = System.nanoTime()
                val out = try { block() } catch (e: Throwable) { "EXCEPTION: $e" }
                val ms = (System.nanoTime() - t0) / 1_000_000.0
                val ok = out.startsWith(expectPrefix)
                allOk = allOk && ok
                sb.append("== $label: ${if (ok) "PASS" else "FAIL"} (%.1f ms)\n".format(ms))
                sb.append(out).append("\n\n")
                Log.i("BeWeeSpike", "$label (%.1f ms):\n$out".format(ms))
            }

            Log.i("BeWeeSpike", info.replace("\n", " | "))
            section("OpenMLS round-trip", { uniffi.mls_ffi.mlsRoundtrip() }, "PASS")
            section("OpenMLS multi-device scenario", { uniffi.mls_ffi.mlsScenario() }, "ALL PASS")
            sb.append(if (allOk) "RESULT: ALL TESTS PASSED" else "RESULT: SOME TESTS FAILED")
            Log.i("BeWeeSpike", if (allOk) "RESULT: ALL TESTS PASSED" else "RESULT: SOME TESTS FAILED")

            runOnUiThread { finishAction(sb.toString(), allOk) }
        }.start()
    }

    override fun onDestroy() {
        keyStorage.cancelPendingAuthentication()
        super.onDestroy()
    }
}
