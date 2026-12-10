package dev.bewee.cryptospike

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/**
 * Minimal on-device test screen for the OpenMLS spike.
 *
 * Tap "Run OpenMLS tests": runs the round-trip and the full multi-device
 * scenario (enrol 2nd device, offline catch-up, revocation, concurrent
 * commits, ...) through the UniFFI-generated Kotlin bindings, then shows the
 * device's CPU architecture, timings and every step with PASS/FAIL.
 * Everything is also written to logcat under tag "BeWeeSpike".
 *
 * No cryptography is implemented here; this only calls the spike library.
 */
class MainActivity : Activity() {

    private lateinit var output: TextView
    private lateinit var runButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        runButton = Button(this).apply {
            text = "Run OpenMLS tests"
            setOnClickListener { runTests() }
        }
        output = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setTextIsSelectable(true)
            text = deviceInfo() + "\n\nTap the button to run the tests."
        }
        val scroll = ScrollView(this).apply { addView(output) }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 24, 24, 24)
            addView(runButton, LinearLayout.LayoutParams(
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

    private fun runTests() {
        runButton.isEnabled = false
        output.setTextColor(Color.GRAY)
        output.text = deviceInfo() + "\n\nRunning…"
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

            runOnUiThread {
                output.text = sb.toString()
                output.setTextColor(if (allOk) Color.rgb(0, 128, 0) else Color.RED)
                runButton.isEnabled = true
                runButton.visibility = View.VISIBLE
            }
        }.start()
    }
}
