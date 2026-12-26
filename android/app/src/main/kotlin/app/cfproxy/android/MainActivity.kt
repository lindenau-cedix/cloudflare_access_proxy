package app.cfproxy.android

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import app.cfproxy.android.core.CheckReport
import app.cfproxy.android.core.Checker
import app.cfproxy.android.core.RouteSpec
import app.cfproxy.android.core.Routes
import java.util.UUID

/** Routes, the start/stop switch, the per-route check and the log. */
class MainActivity : Activity(), ProxyBus.Listener {

    private lateinit var store: RouteStore
    private lateinit var statusView: TextView
    private lateinit var toggleButton: Button
    private lateinit var routesView: LinearLayout
    private lateinit var logView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        store = RouteStore(this)

        statusView = findViewById(R.id.status)
        toggleButton = findViewById(R.id.toggle)
        routesView = findViewById(R.id.routes)
        logView = findViewById(R.id.log)

        toggleButton.setOnClickListener { toggle() }
        findViewById<Button>(R.id.add).setOnClickListener { editRoute(null) }
        findViewById<Button>(R.id.import_button).setOnClickListener { importDialog() }
        findViewById<Button>(R.id.export_button).setOnClickListener { exportDialog() }
        findViewById<Button>(R.id.clear_log).setOnClickListener {
            LogBuffer.clear()
            showLog()
        }
        val logBox = findViewById<CheckBox>(R.id.log_requests)
        logBox.isChecked = store.logRequests
        logBox.setOnCheckedChangeListener { _, checked ->
            store.logRequests = checked
            restartIfRunning()
        }

        requestNotificationPermission()
    }

    override fun onStart() {
        super.onStart()
        ProxyBus.add(this)
        showRoutes()
        showLog()
    }

    override fun onStop() {
        ProxyBus.remove(this)
        super.onStop()
    }

    override fun onState(state: ProxyState) {
        runOnUiThread { render(state) }
    }

    private fun render(state: ProxyState) {
        when (state) {
            is ProxyState.Stopped -> {
                statusView.text = getString(R.string.status_stopped)
                toggleButton.setText(R.string.start)
            }
            is ProxyState.Running -> {
                val lines = state.routes.joinToString("\n") { (listen, upstream) -> "$listen → $upstream" }
                statusView.text = getString(R.string.status_running, state.routes.size) + "\n" + lines
                toggleButton.setText(R.string.stop)
            }
            is ProxyState.Failed -> {
                statusView.text = getString(R.string.status_failed, state.message)
                toggleButton.setText(R.string.start)
            }
        }
    }

    private fun toggle() {
        if (ProxyBus.state is ProxyState.Running) {
            ProxyService.stop(this)
        } else if (store.all().isEmpty()) {
            toast(getString(R.string.add_a_route_first))
        } else {
            ProxyService.start(this)
        }
    }

    // -- routes ---------------------------------------------------------------

    private fun showRoutes() {
        routesView.removeAllViews()
        val routes = store.all()
        if (routes.isEmpty()) {
            val empty = TextView(this)
            empty.setText(R.string.no_routes)
            routesView.addView(empty)
            return
        }
        for (route in routes) {
            val row = LayoutInflater.from(this).inflate(R.layout.item_route, routesView, false)
            row.findViewById<TextView>(R.id.title).text = "${route.listen} → ${route.upstream}"
            row.findViewById<TextView>(R.id.subtitle).text = getString(R.string.token_of, route.clientId)
            row.findViewById<Button>(R.id.check).setOnClickListener { check(route) }
            row.findViewById<Button>(R.id.edit).setOnClickListener { editRoute(route) }
            row.findViewById<Button>(R.id.delete).setOnClickListener { confirmDelete(route) }
            routesView.addView(row)
        }
    }

    private fun check(route: StoredRoute) {
        val single = try {
            Routes.build(
                listOf(RouteSpec(route.listen, route.upstream, route.clientId, store.secretOf(route.id) ?: "")),
            ).first()
        } catch (e: IllegalArgumentException) {
            message(getString(R.string.check_title, route.listen), e.message ?: "")
            return
        }
        toast(getString(R.string.checking))
        background(
            work = { Checker().check(single) },
            then = { report -> message(getString(R.string.check_title, route.listen), reportText(report)) },
        )
    }

    private fun reportText(report: CheckReport): String = buildString {
        append("GET ").append(report.target).append('\n')
        report.error?.let { append("error: ").append(it).append('\n') }
        report.status?.let { append("status: ").append(it).append('\n') }
        report.cfRay?.let { append("cf-ray: ").append(it).append('\n') }
        report.contentType?.let { append("content-type: ").append(it).append('\n') }
        if (report.error == null) append("verdict: ").append(report.verdict).append('\n')
    }

    private fun editRoute(existing: StoredRoute?) {
        val view = LayoutInflater.from(this).inflate(R.layout.dialog_route, null)
        val portInput = view.findViewById<EditText>(R.id.port)
        val upstreamInput = view.findViewById<EditText>(R.id.upstream)
        val clientIdInput = view.findViewById<EditText>(R.id.client_id)
        val secretInput = view.findViewById<EditText>(R.id.client_secret)
        if (existing != null) {
            portInput.setText(existing.listen.substringAfterLast(':'))
            upstreamInput.setText(existing.upstream)
            clientIdInput.setText(existing.clientId)
            if (store.secretOf(existing.id) == null) {
                secretInput.hint = getString(R.string.secret_unreadable)
            }
        }
        AlertDialog.Builder(this)
            .setTitle(if (existing == null) R.string.add_route else R.string.edit_route)
            .setView(view)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.save) { _, _ ->
                saveRoute(existing, portInput.text.toString(), upstreamInput.text.toString(),
                    clientIdInput.text.toString(), secretInput.text.toString())
            }
            .show()
    }

    private fun saveRoute(existing: StoredRoute?, port: String, upstream: String, clientId: String, secret: String) {
        val listen = try {
            val (host, port2) = Routes.parseListen("${Routes.LOOPBACK}:${port.trim()}")
            "$host:$port2"
        } catch (e: IllegalArgumentException) {
            toast(e.message ?: getString(R.string.invalid_route))
            return
        }
        val clash = store.all().firstOrNull { it.listen == listen && it.id != existing?.id }
        if (clash != null) {
            toast(getString(R.string.listen_in_use, listen))
            return
        }
        try {
            Routes.parseUpstream(upstream)
        } catch (e: IllegalArgumentException) {
            toast(e.message ?: getString(R.string.invalid_route))
            return
        }
        if (clientId.isBlank() || (secret.isBlank() && (existing == null || store.secretOf(existing.id) == null))) {
            toast(getString(R.string.credentials_required))
            return
        }
        val id = existing?.id ?: UUID.randomUUID().toString()
        store.save(
            StoredRoute(id, listen, Routes.parseUpstream(upstream).toString(), clientId.trim()),
            secret.ifBlank { null },
        )
        showRoutes()
        restartIfRunning()
    }

    private fun confirmDelete(route: StoredRoute) {
        AlertDialog.Builder(this)
            .setTitle(R.string.delete_route)
            .setMessage("${route.listen} → ${route.upstream}")
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.delete) { _, _ ->
                store.delete(route.id)
                showRoutes()
                restartIfRunning()
            }
            .show()
    }

    private fun restartIfRunning() {
        if (ProxyBus.state is ProxyState.Running) ProxyService.start(this)
    }

    // -- import and export ------------------------------------------------------

    private fun importDialog() {
        val input = EditText(this).apply {
            minLines = 6
            gravity = android.view.Gravity.TOP or android.view.Gravity.START
            hint = getString(R.string.import_hint)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.import_routes)
            .setView(input)
            .setNeutralButton(R.string.from_file) { _, _ ->
                startActivityForResult(
                    Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*"),
                    REQUEST_IMPORT,
                )
            }
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.import_routes) { _, _ -> importText(input.text.toString()) }
            .show()
    }

    private fun importText(text: String) {
        background(
            work = { store.import(text) },
            then = { count ->
                toast(getString(R.string.imported, count))
                showRoutes()
                restartIfRunning()
            },
            onError = { error -> message(getString(R.string.import_routes), error.message ?: "") },
        )
    }

    private fun exportDialog() {
        AlertDialog.Builder(this)
            .setTitle(R.string.export_routes)
            .setMessage(R.string.export_warning)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.export_routes) { _, _ ->
                startActivityForResult(
                    Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("application/json")
                        .putExtra(Intent.EXTRA_TITLE, "routes.json"),
                    REQUEST_EXPORT,
                )
            }
            .show()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data ?: return
        if (resultCode != RESULT_OK) return
        when (requestCode) {
            REQUEST_IMPORT -> background(
                work = { contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: "" },
                then = { text -> importText(text) },
                onError = { error -> message(getString(R.string.import_routes), error.message ?: "") },
            )
            REQUEST_EXPORT -> background(
                work = {
                    val json = store.export()
                    contentResolver.openOutputStream(uri)?.use { it.write(json.toByteArray(Charsets.UTF_8)) }
                    true
                },
                then = { toast(getString(R.string.exported)) },
                onError = { error -> message(getString(R.string.export_routes), error.message ?: "") },
            )
        }
    }

    // -- log ----------------------------------------------------------------------

    private fun showLog() {
        logView.text = LogBuffer.all().takeLast(200).joinToString("\n")
    }

    // -- helpers ------------------------------------------------------------------

    private fun <T> background(work: () -> T, then: (T) -> Unit, onError: (Exception) -> Unit = { error ->
        message(getString(R.string.app_name), error.message ?: "")
    }) {
        Thread {
            var value: T? = null
            var error: Exception? = null
            try {
                value = work()
            } catch (e: Exception) {
                error = e
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                val failure = error
                if (failure != null) onError(failure) else then(value!!)
            }
        }.start()
    }

    private fun message(title: String, text: String) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(text)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun toast(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show()
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
    }

    private companion object {
        const val REQUEST_NOTIFICATIONS = 1
        const val REQUEST_IMPORT = 2
        const val REQUEST_EXPORT = 3
    }
}
