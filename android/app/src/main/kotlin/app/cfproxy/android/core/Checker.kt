package app.cfproxy.android.core

import java.io.ByteArrayOutputStream

/** How one route answered a check. */
data class CheckReport(
    val target: String,
    val code: Int?,
    val status: String?,
    val cfRay: String?,
    val contentType: String?,
    val verdict: String,
    /** True when the edge refused the service token. */
    val rejected: Boolean,
    val error: String?,
)

/**
 * Sends one request per route with the service token and reports how it was
 * answered, so a token or policy problem can be told apart from an origin
 * problem without reading the access log.
 */
class Checker(private val settings: ProxySettings = ProxySettings()) {

    fun check(route: Route, path: String = "/"): CheckReport {
        val requestTarget = joinPath(route.upstream.basePath, path)
        val target = "${route.upstream.scheme}://${route.upstream.hostHeader}$requestTarget"
        val connector = UpstreamConnector(route.upstream, settings.copy(responseHeaderTimeoutMs = 30_000))
        try {
            val connection = connector.open(reuse = false)
            try {
                connection.output.write("GET $requestTarget HTTP/1.1\r\n".toByteArray(Charsets.ISO_8859_1))
                Headers(
                    listOf(
                        "Host" to route.upstream.hostHeader,
                        Sanitize.CLIENT_ID_HEADER to route.clientId,
                        Sanitize.SECRET_HEADER to route.clientSecret,
                        "Connection" to "close",
                    ),
                ).writeTo(connection.output)
                connection.output.write("\r\n".toByteArray(Charsets.ISO_8859_1))
                connection.output.flush()
                connection.socket.soTimeout = HEADER_TIMEOUT_MS

                val status = Http.readStatusLine(connection.reader)
                val headers = Http.readHeaders(connection.reader)
                val body = readBody(connection, headers, status.code)
                val verdict = Classify.classify(status.code, headers, body)
                val reason = if (status.reason.isEmpty()) "" else " ${status.reason}"
                val ray = headers.first("Cf-Ray")
                return CheckReport(
                    target = target,
                    code = status.code,
                    status = "${status.code}$reason",
                    cfRay = if (ray != null) "$ray (answered by Cloudflare)" else "absent (this answer probably did not come from the Cloudflare edge)",
                    contentType = headers.first("Content-Type"),
                    verdict = verdict.text,
                    rejected = verdict.rejected,
                    error = null,
                )
            } finally {
                connection.close()
            }
        } catch (e: Exception) {
            return CheckReport(target, null, null, null, null, "", false, "request to ${route.upstream.host} failed: ${e.message}")
        } finally {
            connector.close()
        }
    }

    /** The first 64 KiB are enough to tell an edge page from an origin answer. */
    private fun readBody(connection: Connection, headers: Headers, code: Int): ByteArray {
        val reader = connection.reader
        val out = ByteArrayOutputStream()
        when {
            code in 100..199 || code == 204 || code == 304 -> Unit
            isChunked(headers) -> copyChunkedBounded(reader, out, MAX_BODY)
            else -> {
                val length = contentLength(headers)
                if (length != null) {
                    Http.copyFixed(reader, out, minOf(length, MAX_BODY.toLong()))
                } else {
                    // No length at all: the body ends when the upstream closes.
                    connection.socket.soTimeout = UNTIL_CLOSE_TIMEOUT_MS
                    try {
                        Http.copyUntilEof(reader, out)
                    } catch (e: java.net.SocketTimeoutException) {
                        // The upstream kept the connection open after all.
                    }
                }
            }
        }
        return out.toByteArray()
    }

    private fun copyChunkedBounded(reader: ByteReader, out: ByteArrayOutputStream, max: Int) {
        try {
            Http.copyChunked(reader, LimitOutputStream(out, max))
        } catch (e: HttpException) {
            // A body that stops early still says what the answer was.
        }
    }

    private companion object {
        const val MAX_BODY = 64 * 1024
        const val HEADER_TIMEOUT_MS = 30_000
        const val UNTIL_CLOSE_TIMEOUT_MS = 5_000

        fun joinPath(base: String, path: String): String = base + "/" + path.trimStart('/')
    }
}

/** An output stream that stops accepting bytes past [limit]. */
private class LimitOutputStream(
    private val out: java.io.OutputStream,
    private val limit: Int,
) : java.io.OutputStream() {
    private var written = 0

    override fun write(b: Int) {
        if (written < limit) {
            out.write(b)
            written++
        }
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        val n = minOf(len, limit - written)
        if (n > 0) {
            out.write(b, off, n)
            written += n
        }
    }

    override fun flush() = out.flush()
}
