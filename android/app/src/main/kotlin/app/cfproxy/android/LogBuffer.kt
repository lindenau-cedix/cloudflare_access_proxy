package app.cfproxy.android

import android.util.Log
import app.cfproxy.android.core.ProxyLog
import java.util.ArrayDeque

/** The last few hundred lines the proxy wrote, for the log on the screen. */
object LogBuffer {

    private const val MAX_LINES = 500
    private val lines = ArrayDeque<String>()

    val log = ProxyLog { line ->
        Log.i("cfproxy", line)
        add(line)
    }

    @Synchronized
    fun add(line: String) {
        lines.addLast(line)
        while (lines.size > MAX_LINES) lines.removeFirst()
    }

    @Synchronized
    fun all(): List<String> = lines.toList()

    @Synchronized
    fun clear() {
        lines.clear()
    }
}

/** What the proxy is doing right now. */
sealed class ProxyState {
    object Stopped : ProxyState()
    data class Running(val routes: List<Pair<String, String>>) : ProxyState()
    data class Failed(val message: String) : ProxyState()
}

/** Lets the service tell the screen what happened, without binding to it. */
object ProxyBus {

    interface Listener {
        fun onState(state: ProxyState)
    }

    @Volatile
    var state: ProxyState = ProxyState.Stopped
        private set

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<Listener>()

    fun add(listener: Listener) {
        listeners += listener
        listener.onState(state)
    }

    fun remove(listener: Listener) {
        listeners -= listener
    }

    fun post(state: ProxyState) {
        this.state = state
        listeners.forEach { it.onState(state) }
    }
}
