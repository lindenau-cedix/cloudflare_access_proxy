package app.cfproxy.android.core

import java.net.MalformedURLException
import java.net.URL

/** The service behind Access: scheme, host, port and an optional base path. */
data class Upstream(val scheme: String, val host: String, val port: Int, val basePath: String) {

    /** What goes into the Host header: no port when it is the scheme's default. */
    val hostHeader: String
        get() = if ((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) {
            host
        } else {
            "$host:$port"
        }

    override fun toString(): String = "$scheme://$hostHeader$basePath"
}

/** One local port in front of one upstream, with the token that gets it past the edge. */
data class Route(
    val listenHost: String,
    val listenPort: Int,
    val upstream: Upstream,
    val clientId: String,
    val clientSecret: String,
) {
    val listen: String get() = "$listenHost:$listenPort"
}

/** A route as the user wrote it, before validation. */
data class RouteSpec(
    val listen: String,
    val upstream: String,
    val clientId: String = "",
    val clientSecret: String = "",
    val clientIdEnv: String = "",
    val clientSecretEnv: String = "",
)

/** Validates what the user wrote and resolves the credentials. */
object Routes {

    /** The only address the app binds: a local port has no authentication. */
    const val LOOPBACK = "127.0.0.1"

    /**
     * Accepts a full URL or a bare host (which gets https://). A base path is
     * kept and prefixed to every request path.
     */
    fun parseUpstream(raw: String): Upstream {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) throw IllegalArgumentException("upstream is empty")
        val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        val url = try {
            URL(withScheme)
        } catch (e: MalformedURLException) {
            throw IllegalArgumentException("invalid upstream \"$raw\": ${e.message}")
        }
        val scheme = url.protocol.lowercase()
        if (scheme != "http" && scheme != "https") {
            throw IllegalArgumentException("upstream scheme must be http or https, got \"${url.protocol}\"")
        }
        if (url.host.isEmpty()) throw IllegalArgumentException("upstream \"$raw\" has no host")
        if (url.userInfo != null) {
            throw IllegalArgumentException(
                "upstream must not carry userinfo; authenticate with the Access service token",
            )
        }
        val port = if (url.port != -1) url.port else url.defaultPort
        return Upstream(scheme, url.host, port, url.path.trimEnd('/'))
    }

    /** Accepts `127.0.0.1:PORT` and `localhost:PORT`; nothing else is reachable from the device alone. */
    fun parseListen(raw: String): Pair<String, Int> {
        val trimmed = raw.trim()
        val colon = trimmed.lastIndexOf(':')
        val host = if (colon > 0) trimmed.substring(0, colon).trim() else ""
        val port = if (colon > 0) trimmed.substring(colon + 1).toIntOrNull() else null
        if (host.isEmpty() || port == null || port !in 1..65535) {
            throw IllegalArgumentException("invalid listen address \"$raw\"")
        }
        if (!host.equals(LOOPBACK, ignoreCase = true) && !host.equals("localhost", ignoreCase = true)) {
            throw IllegalArgumentException(
                "listen address $trimmed must be loopback ($LOOPBACK or localhost): the port has no authentication",
            )
        }
        return LOOPBACK to port
    }

    fun build(specs: List<RouteSpec>): List<Route> {
        if (specs.isEmpty()) throw IllegalArgumentException("no routes configured")
        val routes = mutableListOf<Route>()
        val seen = mutableMapOf<String, Int>()
        specs.forEachIndexed { index, spec ->
            val where = "route ${index + 1}"
            if (spec.listen.isBlank()) throw IllegalArgumentException("$where: listen address is empty")
            val (host, port) = try {
                parseListen(spec.listen)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("$where: ${e.message}")
            }
            val listen = "$host:$port"
            val first = seen[listen]
            if (first != null) {
                throw IllegalArgumentException("$where: listen address $listen is already used by route $first")
            }
            seen[listen] = index + 1

            val upstream = try {
                parseUpstream(spec.upstream)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("$where: ${e.message}")
            }
            val clientId = credential(where, "client_id", spec.clientId, spec.clientIdEnv)
            val secret = credential(where, "client_secret", spec.clientSecret, spec.clientSecretEnv)
            routes += Route(host, port, upstream, clientId, secret)
        }
        return routes
    }

    /**
     * Takes the literal value. Environment variables do not exist on Android,
     * so a route that names one is refused instead of silently going without.
     */
    private fun credential(where: String, literalName: String, literal: String, envVar: String): String {
        if (literal.isNotEmpty() && envVar.isNotEmpty()) {
            throw IllegalArgumentException("$where: $literalName and ${literalName}_env are both set; use one")
        }
        if (envVar.isNotEmpty()) {
            throw IllegalArgumentException(
                "$where: ${literalName}_env is not available on Android: put $literalName in the route",
            )
        }
        if (literal.isBlank()) throw IllegalArgumentException("$where: $literalName is required")
        return literal.trim()
    }
}
