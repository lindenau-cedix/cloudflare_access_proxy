package app.cfproxy.android.core

import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/** Settings that apply to every route. */
data class ProxySettings(
    /** One line per proxied request, prefixed with the listener. */
    val logRequests: Boolean = false,
    /** Give up on an upstream whose response headers take longer than this; 0 means no limit. */
    val responseHeaderTimeoutMs: Int = 0,
    val connectTimeoutMs: Int = 15_000,
    val handshakeTimeoutMs: Int = 15_000,
    /** How long a local caller may take to send its request line and headers. */
    val headerTimeoutMs: Int = 30_000,
    /** How long a local connection may sit idle between requests. */
    val idleTimeoutMs: Int = 120_000,
    val maxConnections: Int = 128,
)

fun interface ProxyLog {
    fun log(line: String)
}

/** One upstream connection, with the reader that belongs to it. */
class Connection(
    val socket: Socket,
    val reader: ByteReader,
    val output: OutputStream,
    /** True when the connection came from the pool and may be stale. */
    var reused: Boolean,
) : Closeable {
    var idleSince: Long = 0

    override fun close() {
        try {
            socket.close()
        } catch (e: IOException) {
            // Already gone.
        }
    }
}

/**
 * Opens connections to the upstream and keeps idle ones for the next request.
 * TLS is verified against the system roots and the upstream's hostname.
 */
class UpstreamConnector(
    private val upstream: Upstream,
    private val settings: ProxySettings,
) : Closeable {

    private val pool = ArrayDeque<Connection>()
    private val lock = Any()
    private var closed = false

    fun open(reuse: Boolean): Connection {
        if (reuse) {
            synchronized(lock) {
                while (pool.isNotEmpty()) {
                    val connection = pool.removeLast()
                    if (System.currentTimeMillis() - connection.idleSince < IDLE_MS) {
                        connection.reused = true
                        return connection
                    }
                    connection.close()
                }
            }
        }
        return connect()
    }

    /** Hands a connection back for the next request, or closes it. */
    fun release(connection: Connection) {
        synchronized(lock) {
            if (closed || pool.size >= MAX_IDLE) {
                connection.close()
            } else {
                connection.idleSince = System.currentTimeMillis()
                pool.addLast(connection)
            }
        }
    }

    private fun connect(): Connection {
        val plain = Socket()
        try {
            plain.tcpNoDelay = true
            plain.connect(InetSocketAddress(upstream.host, upstream.port), settings.connectTimeoutMs)
            val socket: Socket = if (upstream.scheme == "https") {
                plain.soTimeout = settings.handshakeTimeoutMs
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(plain, upstream.host, upstream.port, true) as SSLSocket
                ssl.soTimeout = settings.handshakeTimeoutMs
                // A raw SSLSocket does not check the hostname unless it is told to.
                ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                ssl.startHandshake()
                ssl
            } else {
                plain
            }
            return Connection(socket, ByteReader(socket.getInputStream()), socket.getOutputStream(), false)
        } catch (e: Exception) {
            try {
                plain.close()
            } catch (ignored: IOException) {
                // Nothing to clean up.
            }
            throw if (e is IOException) e else IOException("connecting to ${upstream.host} failed: ${e.message}", e)
        }
    }

    override fun close() {
        synchronized(lock) {
            closed = true
            pool.forEach { it.close() }
            pool.clear()
        }
    }

    private companion object {
        const val IDLE_MS = 90_000L
        const val MAX_IDLE = 16
    }
}

/** One local port in front of one upstream. */
class RouteServer(
    val route: Route,
    private val settings: ProxySettings,
    private val log: ProxyLog,
    private val connector: UpstreamConnector = UpstreamConnector(route.upstream, settings),
) : Closeable {

    private var serverSocket: ServerSocket? = null
    private val workers = ThreadPoolExecutor(
        0, settings.maxConnections, 60L, TimeUnit.SECONDS, SynchronousQueue(),
    )

    @Volatile
    private var closed = false

    /** The port actually bound; differs from the route's only when that was 0. */
    val port: Int get() = serverSocket?.localPort ?: route.listenPort

    val listen: String get() = "${route.listenHost}:$port"

    fun bind() {
        val socket = ServerSocket()
        socket.reuseAddress = true
        socket.bind(InetSocketAddress(InetAddress.getByName(route.listenHost), route.listenPort), 50)
        serverSocket = socket
    }

    fun start() {
        thread(name = "cfproxy-${route.listenPort}", isDaemon = true) { acceptLoop() }
    }

    private fun acceptLoop() {
        val socket = serverSocket ?: return
        while (!closed) {
            val client = try {
                socket.accept()
            } catch (e: IOException) {
                if (closed) return else continue
            }
            try {
                workers.execute { handle(client) }
            } catch (e: RejectedExecutionException) {
                try {
                    respond(client.getOutputStream(), 503, "Service Unavailable", "cfproxy: too many connections\n")
                } catch (ignored: IOException) {
                    // The caller is gone.
                }
                closeQuietly(client)
            }
        }
    }

    private fun handle(client: Socket) {
        val clientHost = client.inetAddress?.hostAddress ?: "?"
        try {
            client.tcpNoDelay = true
            val reader = ByteReader(client.getInputStream())
            val out = client.getOutputStream()
            var first = true
            while (!closed) {
                client.soTimeout = if (first) settings.headerTimeoutMs else settings.idleTimeoutMs
                first = false
                val line = try {
                    Http.readRequestLine(reader)
                } catch (e: SocketTimeoutException) {
                    return
                } catch (e: HttpException) {
                    respond(out, 400, "Bad Request", "cfproxy: malformed request\n")
                    return
                }
                if (line == null) return
                if (line.method.equals("CONNECT", ignoreCase = true)) {
                    respond(
                        out, 405, "Method Not Allowed",
                        "cfproxy: CONNECT is not supported; the proxy forwards HTTP requests to a fixed upstream\n",
                    )
                    return
                }
                val headers = try {
                    Http.readHeaders(reader)
                } catch (e: HttpException) {
                    respond(out, 400, "Bad Request", "cfproxy: malformed request\n")
                    return
                }
                if (!forward(client, line, headers, reader, out, clientHost)) return
            }
        } catch (e: IOException) {
            // The local caller hung up.
        } finally {
            closeQuietly(client)
        }
    }

    /** Proxies one request; false ends the local connection. */
    private fun forward(
        client: Socket,
        line: RequestLine,
        requestHeaders: Headers,
        reader: ByteReader,
        out: OutputStream,
        clientHost: String,
    ): Boolean {
        val started = System.currentTimeMillis()
        val target = target(line.target)
        val upgrade = requestHeaders.all("Connection").any { hasToken(it, "upgrade") } &&
            requestHeaders.contains("Upgrade")
        val chunked = isChunked(requestHeaders)
        val length = contentLength(requestHeaders)
        val hasBody = chunked || (length != null && length > 0)
        val expectContinue = hasBody && hasToken(requestHeaders.first("Expect"), "100-continue")
        // Only a request that can be sent again is tried on a pooled connection.
        val reusable = line.method in IDEMPOTENT && !hasBody && !upgrade
        val callerCloses = hasToken(requestHeaders.first("Connection"), "close") ||
            (line.version == "HTTP/1.0" && !hasToken(requestHeaders.first("Connection"), "keep-alive"))

        val upstreamHeaders = Sanitize.request(
            Headers(requestHeaders.entries()), route.upstream.hostHeader, route.clientId, route.clientSecret,
        )
        for (name in HOP_BY_HOP) upstreamHeaders.remove(name)
        // The protocol switch goes to the upstream as such. A request that
        // asks for none keeps none: "Connection: Upgrade" on an ordinary
        // request would cost the upstream its connection pool.
        if (upgrade) {
            upstreamHeaders.set("Connection", "Upgrade")
            upstreamHeaders.set("Upgrade", requestHeaders.first("Upgrade") ?: "websocket")
        } else {
            upstreamHeaders.remove("Upgrade")
        }

        var connection: Connection? = null
        var first: StatusLine? = null
        var bodySent = !hasBody
        var answered = false
        try {
            var attempt = 0
            while (true) {
                val candidate = connector.open(reuse = reusable && attempt == 0)
                try {
                    candidate.output.write(
                        "${line.method} $target HTTP/1.1\r\n".toByteArray(Charsets.ISO_8859_1),
                    )
                    upstreamHeaders.writeTo(candidate.output)
                    candidate.output.write("\r\n".toByteArray(Charsets.ISO_8859_1))
                    candidate.output.flush()
                    // A request without a body is answered right away, and so is
                    // one that still owes a body with Expect: 100-continue. That
                    // is also where a pooled connection turns out to be stale.
                    if (!hasBody || expectContinue) {
                        candidate.socket.soTimeout = settings.responseHeaderTimeoutMs
                        first = Http.readStatusLine(candidate.reader)
                    }
                    connection = candidate
                    break
                } catch (e: IOException) {
                    candidate.close()
                    if (attempt == 0 && candidate.reused && reusable) {
                        attempt++
                        continue
                    }
                    throw e
                } catch (e: HttpException) {
                    candidate.close()
                    if (attempt == 0 && candidate.reused && reusable) {
                        attempt++
                        continue
                    }
                    throw e
                }
            }
            val upstream = connection!!

            if (expectContinue) {
                var interim = first ?: throw HttpException("the upstream sent no status line")
                while (interim.code in 100..199 && interim.code != 100 && interim.code != 101) {
                    writeInterim(out, interim, Http.readHeaders(upstream.reader))
                    interim = Http.readStatusLine(upstream.reader)
                }
                first = interim
                if (interim.code == 100) {
                    // The caller may now send the body.
                    writeInterim(out, interim, Http.readHeaders(upstream.reader))
                    answered = true
                    first = null
                }
            }
            if (first == null) {
                if (!sendBody(upstream, reader, chunked, length)) {
                    upstream.close()
                    return false
                }
                bodySent = true
                upstream.socket.soTimeout = settings.responseHeaderTimeoutMs
                first = Http.readStatusLine(upstream.reader)
            }
            // The declared type of `first` is nullable, so the value is pinned here.
            var status: StatusLine = first ?: throw HttpException("the upstream sent no status line")
            while (status.code in 100..199 && status.code != 101) {
                writeInterim(out, status, Http.readHeaders(upstream.reader))
                status = Http.readStatusLine(upstream.reader)
            }

            val responseHeaders = Sanitize.response(Http.readHeaders(upstream.reader))
            // That timeout guarded the response headers only. A body may stream
            // for as long as it likes, and a tunnel has no idle limit at all.
            upstream.socket.soTimeout = 0
            val head = line.method.equals("HEAD", ignoreCase = true)
            val noBody = head || status.code == 204 || status.code == 304
            val closeDelimited = !noBody && !isChunked(responseHeaders) && contentLength(responseHeaders) == null
            val keepAlive = !callerCloses && !closeDelimited && status.code != 101 && bodySent

            answered = true
            out.write(statusLine(status))
            val toCaller = Headers(responseHeaders.entries())
            for (name in HOP_BY_HOP) toCaller.remove(name)
            if (status.code == 101) {
                // The switch comes back to the caller as it came from the
                // upstream, so the caller sees the protocol it asked for.
                toCaller.set("Connection", "Upgrade")
                responseHeaders.first("Upgrade")?.let { toCaller.set("Upgrade", it) }
            } else {
                toCaller.remove("Upgrade")
                if (!keepAlive) toCaller.set("Connection", "close")
            }
            toCaller.writeTo(out)
            out.write("\r\n".toByteArray(Charsets.ISO_8859_1))
            out.flush()

            var bytes = 0L
            var upstreamOpen = true
            var complete = true
            when {
                status.code == 101 -> {
                    tunnel(client, upstream, reader, out)
                    upstream.close()
                    if (settings.logRequests) logLine(started, clientHost, line, target, 101, 0)
                    return false
                }
                noBody -> Unit
                isChunked(responseHeaders) -> bytes = Http.copyChunked(upstream.reader, out)
                else -> {
                    val responseLength = contentLength(responseHeaders)
                    if (responseLength != null) {
                        bytes = Http.copyFixed(upstream.reader, out, responseLength)
                        if (bytes != responseLength) {
                            upstreamOpen = false
                            complete = false
                        }
                    } else {
                        bytes = Http.copyUntilEof(upstream.reader, out)
                        upstreamOpen = false
                    }
                }
            }
            out.flush()

            val upstreamKeepAlive = upstreamOpen && bodySent &&
                (status.version == "HTTP/1.1" && !hasToken(responseHeaders.first("Connection"), "close") ||
                    status.version == "HTTP/1.0" && hasToken(responseHeaders.first("Connection"), "keep-alive"))
            if (upstreamKeepAlive) connector.release(upstream) else upstream.close()
            if (settings.logRequests) logLine(started, clientHost, line, target, status.code, bytes)
            return keepAlive && complete
        } catch (e: IOException) {
            connection?.close()
            if (!answered) badGateway(out, line, target, e)
            return false
        } catch (e: HttpException) {
            connection?.close()
            if (!answered) badGateway(out, line, target, e)
            return false
        }
    }

    /**
     * Copies the request body. False means the local caller hung up (or the
     * upstream went away) in the middle of it; nothing is answered then.
     */
    private fun sendBody(upstream: Connection, reader: ByteReader, chunked: Boolean, length: Long?): Boolean = try {
        when {
            chunked -> Http.copyChunked(reader, upstream.output)
            length != null && length > 0 -> Http.copyFixed(reader, upstream.output, length) == length
            else -> Unit
        }
        upstream.output.flush()
        true
    } catch (e: IOException) {
        false
    } catch (e: HttpException) {
        false
    }

    /**
     * After a 101, both sides speak for themselves until one of them hangs up.
     *
     * Neither socket keeps the timeouts that guard an ordinary request: a quiet
     * WebSocket is not an idle connection. The end of one direction is passed on
     * as a half-close instead of tearing the tunnel down, so a caller that stops
     * sending still receives what the upstream has left to say (and the other way
     * round).
     */
    private fun tunnel(client: Socket, upstream: Connection, reader: ByteReader, out: OutputStream) {
        client.soTimeout = 0
        upstream.socket.soTimeout = 0
        upstream.reader.drainBufferedTo(out)
        out.flush()
        val toCaller = Thread {
            Http.pump(upstream.socket.getInputStream(), out)
            // The upstream stopped talking: the caller has to see the end of it.
            shutdownOutputQuietly(client)
        }
        toCaller.isDaemon = true
        toCaller.start()
        Http.pump(reader, upstream.output)
        // The caller stopped talking: the upstream has to see the end of it.
        shutdownOutputQuietly(upstream.socket)
        try {
            // Wait for the other direction; cutting it off would lose data the
            // upstream is still sending.
            toCaller.join()
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun writeInterim(out: OutputStream, status: StatusLine, headers: Headers) {
        out.write(statusLine(status))
        val interim = Headers(headers.entries())
        for (name in HOP_BY_HOP) interim.remove(name)
        interim.writeTo(out)
        out.write("\r\n".toByteArray(Charsets.ISO_8859_1))
        out.flush()
    }

    private fun badGateway(out: OutputStream, line: RequestLine, target: String, error: Exception) {
        log.log("upstream ${line.method} $target: ${error.message}")
        try {
            respond(out, 502, "Bad Gateway", "cfproxy: upstream request failed\n")
        } catch (e: IOException) {
            // The local caller is gone too.
        }
    }

    private fun logLine(
        started: Long,
        clientHost: String,
        line: RequestLine,
        target: String,
        status: Int,
        bytes: Long,
    ) {
        log.log(
            "$listen $clientHost ${line.method} $target $status ${bytes}B " +
                "${System.currentTimeMillis() - started}ms",
        )
    }

    /** The upstream scheme, host and base path, then what the caller asked for. */
    private fun target(raw: String): String {
        if (raw == "*") return "*"
        val path = if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) {
            val url = URL(raw)
            url.path.ifEmpty { "/" } + (url.query?.let { "?$it" } ?: "")
        } else {
            raw
        }
        return route.upstream.basePath + path
    }

    override fun close() {
        closed = true
        try {
            serverSocket?.close()
        } catch (e: IOException) {
            // Already closed.
        }
        workers.shutdownNow()
        connector.close()
    }

    private companion object {
        val IDEMPOTENT = setOf("GET", "HEAD", "OPTIONS", "TRACE")
        val HOP_BY_HOP = listOf(
            "Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "TE",
        )
    }
}

/** Binds every route and serves it; if one cannot bind, nothing is left bound. */
object Proxy {

    fun start(routes: List<Route>, settings: ProxySettings, log: ProxyLog): List<RouteServer> {
        require(routes.isNotEmpty()) { "no routes configured" }
        val servers = mutableListOf<RouteServer>()
        try {
            for (route in routes) {
                val server = RouteServer(route, settings, log)
                server.bind()
                servers += server
            }
        } catch (e: IOException) {
            servers.forEach { it.close() }
            throw IOException("listen for ${routes[servers.size].listen}: ${e.message}", e)
        }
        servers.forEach { it.start() }
        return servers
    }
}

internal fun hasToken(value: String?, token: String): Boolean =
    value?.split(",")?.any { it.trim().equals(token, ignoreCase = true) } == true

internal fun isChunked(headers: Headers): Boolean =
    headers.first("Transfer-Encoding")?.lowercase()?.contains("chunked") == true

internal fun contentLength(headers: Headers): Long? =
    headers.first("Content-Length")?.trim()?.toLongOrNull()

internal fun statusLine(status: StatusLine): ByteArray {
    val reason = if (status.reason.isEmpty()) "" else " ${status.reason}"
    return "${status.version} ${status.code}$reason\r\n".toByteArray(Charsets.ISO_8859_1)
}

internal fun respond(out: OutputStream, code: Int, reason: String, body: String) {
    val bytes = body.toByteArray(Charsets.UTF_8)
    out.write(
        ("HTTP/1.1 $code $reason\r\nContent-Type: text/plain; charset=utf-8\r\n" +
            "Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n").toByteArray(Charsets.ISO_8859_1),
    )
    out.write(bytes)
    out.flush()
}

internal fun closeQuietly(socket: Socket) {
    try {
        socket.close()
    } catch (e: IOException) {
        // Already closed.
    }
}

/** Ends one direction of a tunnel without cutting the other one off. */
internal fun shutdownOutputQuietly(socket: Socket) {
    try {
        if (!socket.isClosed && !socket.isOutputShutdown) socket.shutdownOutput()
    } catch (e: IOException) {
        // Already gone.
    }
}
