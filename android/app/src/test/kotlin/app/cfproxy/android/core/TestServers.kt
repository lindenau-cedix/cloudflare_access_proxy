package app.cfproxy.android.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

const val TEST_CLIENT_ID = "test-client-id.access"
const val TEST_SECRET = "test-client-secret"
const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

fun bigPayload(n: Int): ByteArray = ByteArray(n) { (it % 251).toByte() }

/** What a stand-in server saw of a request. */
data class TestRequest(val method: String, val target: String, val headers: Headers, val body: ByteArray) {
    val path: String get() = target.substringBefore('?')
    val query: String get() = target.substringAfter('?', "")
}

class TestResponse(
    val status: Int,
    val reason: String,
    val headers: MutableList<Pair<String, String>> = mutableListOf(),
    val body: ByteArray = ByteArray(0),
    /** No body at all (204, 304, a redirect). */
    val empty: Boolean = false,
    /** Writes chunked data, flushing each piece, for streams. */
    val stream: ((OutputStream) -> Unit)? = null,
    /** No length at all: the body ends when the connection closes. */
    val untilClose: Boolean = false,
)

fun interface OriginHandler {
    fun handle(request: TestRequest): TestResponse
}

/** A tiny HTTP/1.1 server on raw sockets, so the tests need nothing but the JDK. */
class TestHttpServer(private val handler: (Conn, TestRequest) -> Unit) : Closeable {

    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort

    class Conn(private val socket: Socket) {
        val reader = ByteReader(socket.getInputStream())
        val out: OutputStream = socket.getOutputStream()

        fun readRequest(): TestRequest? {
            val line = Http.readRequestLine(reader) ?: return null
            val headers = Http.readHeaders(reader)
            val body = ByteArrayOutputStream()
            when {
                isChunked(headers) -> readChunked(reader, body)
                else -> contentLength(headers)?.let { Http.copyFixed(reader, body, it) }
            }
            return TestRequest(line.method, line.target, headers, body.toByteArray())
        }

        fun write(response: TestResponse) {
            val head = StringBuilder("HTTP/1.1 ${response.status} ${response.reason}\r\n")
            val headers = response.headers.toMutableList()
            when {
                response.empty -> if (response.status != 204 && response.status != 304) {
                    headers += "Content-Length" to "0"
                }
                response.untilClose -> headers += "Connection" to "close"
                response.stream != null -> headers += "Transfer-Encoding" to "chunked"
                else -> headers += "Content-Length" to response.body.size.toString()
            }
            for ((name, value) in headers) head.append("$name: $value\r\n")
            head.append("\r\n")
            out.write(head.toString().toByteArray(Charsets.ISO_8859_1))
            out.flush()
            when {
                response.empty -> Unit
                response.untilClose -> {
                    out.write(response.body)
                    out.flush()
                }
                response.stream != null -> {
                    val chunks = ChunkedOutputStream(out)
                    response.stream.invoke(chunks)
                    chunks.finish()
                }
                else -> {
                    out.write(response.body)
                    out.flush()
                }
            }
        }

        fun close() {
            socket.close()
        }
    }

    init {
        thread(isDaemon = true) {
            while (true) {
                val socket = try {
                    server.accept()
                } catch (e: IOException) {
                    return@thread
                }
                thread(isDaemon = true) {
                    try {
                        val conn = Conn(socket)
                        while (true) {
                            val request = conn.readRequest() ?: break
                            handler(conn, request)
                        }
                    } catch (e: Exception) {
                        // The peer hung up or sent something odd.
                    } finally {
                        try {
                            socket.close()
                        } catch (e: IOException) {
                            // Already closed.
                        }
                    }
                }
            }
        }
    }

    override fun close() {
        server.close()
    }
}

/** Reads a chunked body into [out], without its framing. */
private fun readChunked(reader: ByteReader, out: ByteArrayOutputStream) {
    while (true) {
        val line = reader.readLine(1024) ?: return
        val size = line.substringBefore(';').trim().toLongOrNull(16) ?: return
        if (size == 0L) {
            while (true) {
                val trailer = reader.readLine(Http.MAX_LINE) ?: return
                if (trailer.isEmpty()) return
            }
        }
        if (Http.copyFixed(reader, out, size) != size) return
        reader.readLine(2)
    }
}

/** Writes each piece as its own chunk and flushes it, like a streaming origin. */
private class ChunkedOutputStream(private val out: OutputStream) : OutputStream() {

    override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

    override fun write(b: ByteArray, off: Int, len: Int) {
        if (len == 0) return
        out.write("${len.toString(16)}\r\n".toByteArray(Charsets.ISO_8859_1))
        out.write(b, off, len)
        out.write("\r\n".toByteArray(Charsets.ISO_8859_1))
        out.flush()
    }

    override fun flush() = out.flush()

    fun finish() {
        out.write("0\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
        out.flush()
    }
}

/** Stands in for the service behind Access. */
class TestOrigin : OriginHandler, Closeable {

    val hits = AtomicInteger()
    private val last = AtomicReference<TestRequest?>(null)
    fun lastSeen(): TestRequest? = last.get()

    @Volatile
    var sseFinished = false

    private val server = TestHttpServer { conn, request ->
        val response = handle(request)
        conn.write(response)
        if (response.untilClose) conn.close()
    }

    val port: Int get() = server.port

    override fun handle(request: TestRequest): TestResponse {
        hits.incrementAndGet()
        last.set(request)
        return when (request.path) {
            "/api/echo" -> TestResponse(
                200, "OK",
                mutableListOf("Content-Type" to "application/json"),
                echoJson(request).toByteArray(),
            )
            "/api/redirect" -> TestResponse(302, "Found", mutableListOf("Location" to "/api/echo"), empty = true)
            "/api/altsvc" -> TestResponse(
                200, "OK",
                mutableListOf(
                    "Alt-Svc" to """h3=":443"; ma=86400""",
                    "X-Kept" to "yes",
                    "Content-Type" to "text/plain; charset=utf-8",
                ),
                "ok\n".toByteArray(),
            )
            "/api/big" -> TestResponse(
                200, "OK",
                mutableListOf("Content-Type" to "application/octet-stream"),
                bigPayload(1 shl 20),
            )
            "/api/chunked" -> TestResponse(
                200, "OK",
                stream = { out ->
                    out.write("chunk-a".toByteArray())
                    out.flush()
                    out.write("chunk-b".toByteArray())
                },
            )
            "/api/sse" -> TestResponse(
                200, "OK",
                mutableListOf("Content-Type" to "text/event-stream"),
                stream = { out ->
                    for (i in 0..2) {
                        out.write("data: event-$i\n\n".toByteArray())
                        out.flush()
                        Thread.sleep(60)
                    }
                    sseFinished = true
                },
            )
            "/api/auth" -> TestResponse(
                401, "Unauthorized",
                mutableListOf("Content-Type" to "application/json"),
                """{"error":"unauthorized"}""".toByteArray(),
            )
            "/api/empty" -> TestResponse(204, "No Content", empty = true)
            "/api/close" -> TestResponse(200, "OK", body = "close-delimited".toByteArray(), untilClose = true)
            else -> TestResponse(
                404, "Not Found",
                mutableListOf("Content-Type" to "application/json"),
                """{"error":"not found"}""".toByteArray(),
            )
        }
    }

    private fun echoJson(request: TestRequest): String {
        val headers = JSONObject()
        for ((name, value) in request.headers.entries()) {
            val values = headers.optJSONArray(name) ?: JSONArray().also { headers.put(name, it) }
            values.put(value)
        }
        return JSONObject()
            .put("method", request.method)
            .put("path", request.path)
            .put("query", request.query)
            .put("host", request.headers.first("Host") ?: "")
            .put("header", headers)
            .put("body", request.body.toString(Charsets.UTF_8))
            .toString()
    }

    override fun close() {
        server.close()
    }
}

/**
 * Stands in for Cloudflare Access in front of the origin: it answers like an
 * identity policy, like a rejected service token, or it forwards.
 */
class TestEdge(private val origin: TestOrigin, private val policy: String) : Closeable {

    private val last = AtomicReference<Headers?>(null)
    fun lastSeen(): Headers? = last.get()

    private val server = TestHttpServer { conn, request ->
        last.set(request.headers)
        val host = request.headers.first("Host") ?: ""
        when {
            policy != "service-auth" -> conn.write(
                TestResponse(
                    302, "Found",
                    mutableListOf("Location" to "https://team.cloudflareaccess.com/cdn-cgi/access/login/$host?kid=mock"),
                    empty = true,
                ),
            )
            request.headers.all("CF-Access-Client-Id") != listOf(TEST_CLIENT_ID) ||
                request.headers.all("CF-Access-Client-Secret") != listOf(TEST_SECRET) -> conn.write(
                TestResponse(
                    403, "Forbidden",
                    mutableListOf("Content-Type" to "text/html; charset=UTF-8", "Cf-Ray" to "mockray-reject"),
                    "<html><body>Cloudflare Access: invalid service token</body></html>".toByteArray(),
                ),
            )
            else -> {
                val forwarded = request.copy(
                    headers = Headers(request.headers.entries() + ("Cf-Access-Jwt-Assertion" to "mock.jwt")),
                )
                val response = origin.handle(forwarded)
                response.headers += "Cf-Ray" to "mockray-pass"
                conn.write(response)
                if (response.untilClose) conn.close()
            }
        }
    }

    val port: Int get() = server.port

    override fun close() {
        server.close()
    }
}

/** An origin that completes a WebSocket handshake by hand and echoes raw bytes. */
class RawUpgradeOrigin : Closeable {

    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    private val last = AtomicReference<Headers?>(null)
    fun lastSeen(): Headers? = last.get()

    init {
        thread(isDaemon = true) {
            while (true) {
                val socket = try {
                    server.accept()
                } catch (e: Exception) {
                    return@thread
                }
                thread(isDaemon = true) connection@{ handle(socket) }
            }
        }
    }

    private fun handle(socket: Socket) {
        try {
            val reader = ByteReader(socket.getInputStream())
            Http.readRequestLine(reader) ?: return
            val headers = Http.readHeaders(reader)
            last.set(headers)
            val key = headers.first("Sec-WebSocket-Key") ?: return
            val digest = MessageDigest.getInstance("SHA-1").digest((key + WS_GUID).toByteArray())
            val accept = Base64.getEncoder().encodeToString(digest)
            val out = socket.getOutputStream()
            out.write(
                ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: $accept\r\n\r\nserver-first\n").toByteArray(),
            )
            out.flush()
            val buffer = ByteArray(4096)
            while (true) {
                val n = socket.getInputStream().read(buffer)
                if (n < 0) break
                out.write(buffer, 0, n)
                out.flush()
            }
        } catch (e: Exception) {
            // The peer hung up.
        } finally {
            socket.close()
        }
    }

    override fun close() {
        server.close()
    }
}

/** An origin that completes a WebSocket handshake and then hangs up at once. */
class HangUpUpgradeOrigin : Closeable {

    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort

    init {
        thread(isDaemon = true) {
            while (true) {
                val socket = try {
                    server.accept()
                } catch (e: Exception) {
                    return@thread
                }
                thread(isDaemon = true) connection@{ handle(socket) }
            }
        }
    }

    private fun handle(socket: Socket) {
        try {
            val reader = ByteReader(socket.getInputStream())
            Http.readRequestLine(reader) ?: return
            val headers = Http.readHeaders(reader)
            val key = headers.first("Sec-WebSocket-Key") ?: return
            val digest = MessageDigest.getInstance("SHA-1").digest((key + WS_GUID).toByteArray())
            val accept = Base64.getEncoder().encodeToString(digest)
            socket.getOutputStream().write(
                ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: $accept\r\n\r\n").toByteArray(),
            )
            socket.getOutputStream().flush()
        } catch (e: Exception) {
            // The peer hung up.
        } finally {
            socket.close()
        }
    }

    override fun close() {
        server.close()
    }
}

/**
 * An origin whose first connection answers and then hangs up without saying
 * so; every later connection answers and stays open.
 */
class FlakyOrigin : Closeable {

    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    val connections = AtomicInteger()

    init {
        thread(isDaemon = true) {
            while (true) {
                val socket = try {
                    server.accept()
                } catch (e: Exception) {
                    return@thread
                }
                val n = connections.incrementAndGet()
                thread(isDaemon = true) connection@{
                    try {
                        val reader = ByteReader(socket.getInputStream())
                        Http.readRequestLine(reader) ?: return@connection
                        Http.readHeaders(reader)
                        val body = if (n == 1) "one" else "two"
                        socket.getOutputStream().write(
                            "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n$body".toByteArray(),
                        )
                        socket.getOutputStream().flush()
                        if (n == 1) {
                            Thread.sleep(50)
                            socket.close()
                        } else {
                            Thread.sleep(2000)
                        }
                    } catch (e: Exception) {
                        // The peer hung up.
                    }
                }
            }
        }
    }

    override fun close() {
        server.close()
    }
}
