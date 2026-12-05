package com.ollie.fridahider

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.topjohnwu.superuser.Shell
import java.io.File
import java.io.FileOutputStream

class MainActivity : AppCompatActivity() {
    private lateinit var tvLogs: TextView
    private lateinit var scrollView: ScrollView
    private lateinit var btnStart: Button
    private lateinit var etPackage: EditText
    private val handler = Handler(Looper.getMainLooper())

    private val PORT = "42187"
    private val HIDDEN_DIR = "/data/local/.sys/"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvLogs = findViewById(R.id.tvLogs)
        scrollView = findViewById(R.id.scrollView)
        btnStart = findViewById(R.id.btnStart)
        etPackage = findViewById(R.id.etPackage)

        btnStart.setOnClickListener {
            val targetPackage = etPackage.text.toString().trim()
            if (targetPackage.isEmpty()) {
                log("[-] Enter a target package.")
                return@setOnClickListener
            }
            btnStart.isEnabled = false
            btnStart.text = "RUNNING..."
            executeStealth(targetPackage)
        }
    }

    private fun log(message: String) {
        handler.post {
            tvLogs.append("$message\n")
            scrollView.post { scrollView.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }

    private fun executeStealth(targetPackage: String) {
        log("[*] Requesting root...")
        Shell.getShell { shell ->
            if (!shell.isRoot) {
                log("[-] Root denied.")
                handler.post { btnStart.isEnabled = true; btnStart.text = "RETRY" }
                return@getShell
            }
            log("[+] Root granted.")

            Shell.cmd("mkdir -p $HIDDEN_DIR").exec()
            extractAsset("frida-server", "fs")
            extractAsset("frida-inject", "fi")
            extractAsset("cloak.js", "cloak.js")

            Shell.cmd("chmod 755 ${HIDDEN_DIR}fs ${HIDDEN_DIR}fi").exec()
            Shell.cmd("killall -9 fs").exec()
            Shell.cmd("killall -9 frida-server").exec()
            Shell.cmd("am force-stop $targetPackage").exec()

            log("[*] Starting Frida Server on port $PORT...")
            Shell.cmd("${HIDDEN_DIR}fs -l 0.0.0.0:$PORT &").exec()
            Thread.sleep(1000)

            log("[*] Spawning $targetPackage...")
            val injectCmd = "cd $HIDDEN_DIR && ./fi -f $targetPackage -s ./cloak.js"

            Thread {
                val result = Shell.cmd(injectCmd).exec()
                result.out.forEach { log("[>] $it") }
                result.err.forEach { log("[-] $it") }
                handler.post {
                    log("[+] Injection complete.")
                    btnStart.isEnabled = true
                    btnStart.text = "LAUNCH AGAIN"
                }
            }.start()
        }
    }

    private fun extractAsset(assetName: String, targetName: String) {
        try {
            val tempFile = File(cacheDir, targetName)
            if (!tempFile.exists()) {
                val inputStream = assets.open(assetName)
                val outputStream = FileOutputStream(tempFile)
                inputStream.copyTo(outputStream)
                inputStream.close()
                outputStream.close()
            }

            Shell.cmd("cp ${tempFile.absolutePath} $HIDDEN_DIR$targetName").exec()
            Shell.cmd("chmod 755 $HIDDEN_DIR$targetName").exec()

            tempFile.delete()
        } catch (e: Exception) {
            log("[-] Failed to extract $assetName: ${e.message}")
        }
    }
}