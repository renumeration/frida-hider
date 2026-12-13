package com.ollie.fridahider

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.topjohnwu.superuser.Shell
import java.io.File
import java.io.FileOutputStream

class MainActivity : AppCompatActivity() {

    private lateinit var spinnerApps: Spinner
    private lateinit var etManual: EditText
    private lateinit var tvLogs: TextView
    private lateinit var scrollView: ScrollView
    private lateinit var btnStart: Button
    private val handler = Handler(Looper.getMainLooper())

    private val PORT = "42187"
    private val HIDDEN_DIR = "/data/local/.sys/"

    data class AppEntry(val label: String, val pkg: String)
    private val installedApps = mutableListOf<AppEntry>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        spinnerApps = findViewById(R.id.spinnerApps)
        etManual = findViewById(R.id.etManual)
        tvLogs = findViewById(R.id.tvLogs)
        scrollView = findViewById(R.id.scrollView)
        btnStart = findViewById(R.id.btnStart)

        loadApps()

        btnStart.setOnClickListener {
            val manual = etManual.text.toString().trim()
            val target = manual.ifEmpty {
                if (spinnerApps.selectedItemPosition in installedApps.indices) {
                    installedApps[spinnerApps.selectedItemPosition].pkg
                } else ""
            }
            if (target.isEmpty()) {
                log("Select or enter a package")
                return@setOnClickListener
            }
            btnStart.isEnabled = false
            btnStart.text = "Running"
            run(target)
        }
    }

    private fun loadApps() {
        val pm = packageManager
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        for (app in apps) {
            if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) continue
            installedApps.add(AppEntry(pm.getApplicationLabel(app).toString(), app.packageName))
        }
        installedApps.sortBy { it.label.lowercase() }
        val items = installedApps.map { "${it.label} (${it.pkg})" }
        spinnerApps.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, items)
    }

    private fun log(msg: String) {
        handler.post {
            tvLogs.append("$msg\n")
            scrollView.post { scrollView.fullScroll(ScrollView.FOCUS_DOWN) }
        }
    }

    private fun run(pkg: String) {
        log("Requesting root")
        Shell.getShell { shell ->
            if (!shell.isRoot) {
                log("Root denied")
                handler.post { btnStart.isEnabled = true; btnStart.text = "Launch" }
                return@getShell
            }
            log("Root granted")

            Shell.cmd("setenforce 0").exec()
            Shell.cmd("mkdir -p $HIDDEN_DIR").exec()

            extract("frida-server", "svc")
            extract("frida-inject", "inj")
            extract("cloak.js", "cloak.js")

            Shell.cmd("chmod 755 ${HIDDEN_DIR}svc ${HIDDEN_DIR}inj").exec()
            Shell.cmd("killall -9 svc 2>/dev/null").exec()
            Shell.cmd("killall -9 frida-server 2>/dev/null").exec()
            Shell.cmd("am force-stop $pkg").exec()

            log("Starting service")
            Shell.cmd("${HIDDEN_DIR}svc -l 0.0.0.0:$PORT &").exec()
            Thread.sleep(1000)

            log("Launching $pkg")
            Shell.cmd("monkey -p $pkg -c android.intent.category.LAUNCHER 1").exec()
            Thread.sleep(1500)

            log("Attaching")
            val cmd = "cd $HIDDEN_DIR && ./inj -n $pkg -s ./cloak.js"

            Thread {
                val result = Shell.cmd(cmd).exec()
                result.out.forEach { log(it) }
                result.err.forEach { log(it) }
                handler.post {
                    log("Done")
                    btnStart.isEnabled = true
                    btnStart.text = "Launch"
                }
            }.start()
        }
    }

    private fun extract(asset: String, target: String) {
        try {
            val out = File(cacheDir, target)
            assets.open(asset).use { inp ->
                FileOutputStream(out).use { outp -> inp.copyTo(outp) }
            }
            Shell.cmd("cp ${out.absolutePath} $HIDDEN_DIR$target").exec()
            Shell.cmd("chmod 755 $HIDDEN_DIR$target").exec()
            out.delete()
        } catch (e: Exception) {
            log("Asset $asset missing")
        }
    }
}