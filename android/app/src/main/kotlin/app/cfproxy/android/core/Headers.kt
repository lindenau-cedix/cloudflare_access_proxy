package app.cfproxy.android.core

import java.io.OutputStream

/**
 * A header list that keeps order, duplicates and the names as they were
 * written. Lookups ignore case, like HTTP does.
 */
class Headers(entries: List<Pair<String, String>> = emptyList()) {

    private val items: MutableList<Pair<String, String>> = entries.toMutableList()

    fun entries(): List<Pair<String, String>> = items.toList()

    fun first(name: String): String? = items.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second

    fun all(name: String): List<String> =
        items.filter { it.first.equals(name, ignoreCase = true) }.map { it.second }

    fun contains(name: String): Boolean = items.any { it.first.equals(name, ignoreCase = true) }

    fun add(name: String, value: String): Headers {
        items += name to value
        return this
    }

    /** Replaces the first value of [name] in place and drops the others. */
    fun set(name: String, value: String): Headers {
        var replaced = false
        val next = mutableListOf<Pair<String, String>>()
        for (entry in items) {
            if (!entry.first.equals(name, ignoreCase = true)) {
                next += entry
            } else if (!replaced) {
                next += entry.first to value
                replaced = true
            }
        }
        if (!replaced) next += name to value
        items.clear()
        items.addAll(next)
        return this
    }

    fun remove(name: String): Headers {
        items.removeAll { it.first.equals(name, ignoreCase = true) }
        return this
    }

    fun writeTo(out: OutputStream) {
        for ((name, value) in items) {
            out.write("$name: $value\r\n".toByteArray(Charsets.ISO_8859_1))
        }
    }
}

/** What the proxy does to the headers of a request and of a response. */
object Sanitize {

    const val CLIENT_ID_HEADER = "CF-Access-Client-Id"
    const val SECRET_HEADER = "CF-Access-Client-Secret"
    const val ACCESS_COOKIE = "CF_Authorization"

    /**
     * Headers Cloudflare Access evaluates. Whatever a local caller sends under
     * these names is dropped before the request leaves the proxy, so a caller
     * can neither override the service token nor forge an identity assertion.
     */
    val ACCESS_HEADERS = listOf(
        CLIENT_ID_HEADER,
        SECRET_HEADER,
        "Cf-Access-Jwt-Assertion",
        "Cf-Access-Authenticated-User-Email",
    )

    /**
     * Caller-supplied hints about the client address. The edge is the authority
     * on that, so the proxy removes them instead of relaying made-up values.
     */
    val FORWARDED_HEADERS = listOf(
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "Forwarded",
    )

    /** Applies every request rule to [headers] and returns it. */
    fun request(headers: Headers, hostHeader: String, clientId: String, clientSecret: String): Headers {
        for (name in ACCESS_HEADERS + FORWARDED_HEADERS) headers.remove(name)
        removeCookie(headers, ACCESS_COOKIE)
        headers.set("Host", hostHeader)
        headers.set(CLIENT_ID_HEADER, clientId)
        headers.set(SECRET_HEADER, clientSecret)
        return headers
    }

    /** Drops one cookie from every Cookie header and keeps the rest. */
    fun removeCookie(headers: Headers, name: String): Headers {
        val lines = headers.all("Cookie")
        if (lines.isEmpty()) return headers
        headers.remove("Cookie")
        val kept = lines
            .flatMap { line -> line.split(";").map { it.trim() }.filter { it.isNotEmpty() } }
            .filter { part -> !part.substringBefore("=").trim().equals(name, ignoreCase = true) }
        if (kept.isNotEmpty()) headers.add("Cookie", kept.joinToString("; "))
        return headers
    }

    /** Applies every response rule to [headers] and returns it. */
    fun response(headers: Headers): Headers = headers.remove("Alt-Svc")
}
