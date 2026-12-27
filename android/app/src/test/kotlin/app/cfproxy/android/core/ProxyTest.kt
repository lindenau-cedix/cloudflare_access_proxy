package app.cfproxy.android.core

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList

/** The proxy against a stand-in origin behind a stand-in Cloudflare edge. */
class ProxyTest {

    private lateinit var origin: TestOrigin
    private lateinit var edge: TestEdge
    private val started = mutableListOf<RouteServer>()

    @Before
    fun setUp() {
        origin = TestOrigin()
        edge = TestEdge(origin, "service-auth")
    }

    @After
    fun tearDown() {
        started.forEach { it.close() }
        edge.close()
        origin.close()
    }

    private fun proxyFor(
        upstream: String,
        id: String = TEST_CLIENT_ID,
        secret: String = TEST_SECRET,
        settings: ProxySettings = ProxySettings(),
        log: ProxyLog = ProxyLog { },
    ): RouteServer {
        val route = Route(Routes.LOOPBACK, 0, Routes.parseUpstream(upstream), id, secret)
        val server = RouteServer(route, settings, log)
        server.bind()
        server.start()
        started += server
        return server
    }

    private fun call(
        port: Int,
        method: String = "GET",
        path: String = "/echo",
        body: ByteArray? = null,
        headers: Map<String, String> = emptyMap(),
        chunked: Boolean = false,
    ): HttpURLConnection {
        val connection = URL("http://127.0.0.1:$port$path").openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = false
        connection.requestMethod = method
        connection.connectTimeout = 10_000
        connection.readTimeout = 10_000
        for ((name, value) in headers) connection.addRequestProperty(name, value)
        if (body != null) {
            connection.doOutput = true
            if (chunked) connection.setChunkedStreamingMode(1024) else connection.setFixedLengthStreamingMode(body.size)
            connection.outputStream.use { it.write(body) }
        }
        connection.responseCode
        return connection
    }

    private fun HttpURLConnection.body(): ByteArray =
        (if (responseCode in 200..299) inputStream else errorStream)?.use { it.readBytes() } ?: ByteArray(0)

    private fun HttpURLConnection.echo(): JSONObject = JSONObject(body().toString(Charsets.UTF_8))

    private fun rawClient(port: Int): Socket = Socket("127.0.0.1", port).apply { soTimeout = 10_000 }

    @Test
    fun a_local_caller_reaches_the_origin_with_the_service_token_and_the_upstream_host() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val got = call(proxy.port, path = "/echo?q=1", headers = mapOf("X-Custom" to "kept")).echo()

        assertEquals("GET", got.getString("method"))
        assertEquals("/api/echo", got.getString("path"))
        assertEquals("q=1", got.getString("query"))
        assertEquals("127.0.0.1:${edge.port}", got.getString("host"))
        assertEquals(listOf(TEST_CLIENT_ID), edge.lastSeen()!!.all("CF-Access-Client-Id"))
        assertEquals(listOf(TEST_SECRET), edge.lastSeen()!!.all("CF-Access-Client-Secret"))
        // The assertion is the edge's, not the caller's.
        assertEquals("mock.jwt", got.getJSONObject("header").getJSONArray("Cf-Access-Jwt-Assertion").getString(0))
        assertEquals("kept", got.getJSONObject("header").getJSONArray("X-Custom").getString(0))
    }

    @Test
    fun headers_a_caller_made_up_cannot_override_the_token_or_forge_an_identity() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(
            proxy.port,
            headers = mapOf(
                "CF-Access-Client-Id" to "attacker-id",
                "CF-Access-Client-Secret" to "attacker-secret",
                "Cf-Access-Jwt-Assertion" to "forged.jwt",
                "Cf-Access-Authenticated-User-Email" to "attacker@example.com",
                "Cookie" to "CF_Authorization=forged; other=keep",
            ),
        )

        assertEquals(200, connection.responseCode)
        val seen = edge.lastSeen()!!
        assertEquals(listOf(TEST_CLIENT_ID), seen.all("CF-Access-Client-Id"))
        assertEquals(listOf(TEST_SECRET), seen.all("CF-Access-Client-Secret"))
        assertEquals(emptyList<String>(), seen.all("Cf-Access-Jwt-Assertion"))
        assertEquals(emptyList<String>(), seen.all("Cf-Access-Authenticated-User-Email"))
        assertEquals(listOf("other=keep"), seen.all("Cookie"))
    }

    @Test
    fun forwarded_hints_from_a_caller_are_dropped() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        call(
            proxy.port,
            headers = mapOf(
                "X-Forwarded-For" to "203.0.113.9",
                "X-Forwarded-Host" to "evil.example",
                "X-Forwarded-Proto" to "https",
                "Forwarded" to "for=203.0.113.9",
            ),
        ).body()

        for (name in Sanitize.FORWARDED_HEADERS) {
            assertEquals(name, emptyList<String>(), edge.lastSeen()!!.all(name))
        }
    }

    @Test
    fun a_rejected_token_reaches_the_caller_as_is_and_the_origin_is_not_hit() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api", secret = "wrong-secret")

        val connection = call(proxy.port)

        assertEquals(403, connection.responseCode)
        assertTrue(connection.body().toString(Charsets.UTF_8).contains("Cloudflare Access"))
        assertEquals(0, origin.hits.get())
    }

    @Test
    fun a_login_redirect_is_not_followed() {
        edge.close()
        edge = TestEdge(origin, "identity")
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port)

        assertEquals(302, connection.responseCode)
        assertTrue(connection.getHeaderField("Location")!!.contains("cloudflareaccess.com"))
        assertEquals(0, origin.hits.get())
    }

    @Test
    fun a_redirect_from_the_origin_is_passed_through() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port, path = "/redirect")

        assertEquals(302, connection.responseCode)
        assertEquals("/api/echo", connection.getHeaderField("Location"))
    }

    @Test
    fun alt_svc_is_dropped_from_responses_and_the_other_headers_survive() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port, path = "/altsvc")

        assertEquals(200, connection.responseCode)
        assertNull(connection.getHeaderField("Alt-Svc"))
        assertEquals("yes", connection.getHeaderField("X-Kept"))
        assertEquals("ok\n", connection.body().toString(Charsets.UTF_8))
    }

    @Test
    fun a_request_body_is_forwarded() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")
        val payload = "payload-".repeat(10_000).toByteArray()

        val got = call(proxy.port, method = "POST", body = payload, headers = mapOf("Content-Type" to "text/plain")).echo()

        assertEquals("POST", got.getString("method"))
        assertEquals(payload.size, got.getString("body").length)
        assertEquals("payload-".repeat(10_000), got.getString("body"))
    }

    @Test
    fun a_chunked_request_body_is_forwarded() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")
        val payload = "chunked-".repeat(5000).toByteArray()

        val got = call(proxy.port, method = "PUT", body = payload, chunked = true).echo()

        assertEquals("PUT", got.getString("method"))
        assertEquals("chunked-".repeat(5000), got.getString("body"))
    }

    @Test
    fun a_large_response_is_forwarded_intact() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port, path = "/big")

        assertEquals(200, connection.responseCode)
        assertArrayEquals(bigPayload(1 shl 20), connection.body())
    }

    @Test
    fun a_chunked_response_is_forwarded() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port, path = "/chunked")

        assertEquals(200, connection.responseCode)
        assertEquals("chunk-achunk-b", connection.body().toString(Charsets.UTF_8))
    }

    @Test
    fun a_response_without_a_body_is_forwarded() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port, path = "/empty")

        assertEquals(204, connection.responseCode)
        assertEquals(0, connection.body().size)
    }

    @Test
    fun events_reach_the_caller_while_the_origin_is_still_writing() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")

        val connection = call(proxy.port, path = "/sse")
        assertEquals("text/event-stream", connection.getHeaderField("Content-Type"))
        val lines = Collections.synchronizedList(mutableListOf<String>())
        val reader = Thread {
            connection.inputStream.bufferedReader().forEachLine { line ->
                if (line.startsWith("data: ")) lines += line
            }
        }
        reader.start()

        val deadline = System.currentTimeMillis() + 10_000
        while (lines.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(10)

        assertEquals(listOf("data: event-0"), lines.toList())
        assertFalse("the first event only arrived after the origin had finished", origin.sseFinished)
        reader.join(10_000)
        assertEquals(listOf("data: event-0", "data: event-1", "data: event-2"), lines.toList())
    }

    @Test
    fun a_websocket_upgrade_is_tunnelled() {
        val upgradeOrigin = RawUpgradeOrigin()
        try {
            val proxy = proxyFor("http://127.0.0.1:${upgradeOrigin.port}")
            val client = rawClient(proxy.port)
            val key = Base64.getEncoder().encodeToString("0123456789abcdef".toByteArray())
            client.getOutputStream().write(
                ("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: $key\r\n\r\n").toByteArray(),
            )
            client.getOutputStream().flush()

            val reader = ByteReader(client.getInputStream())
            val status = Http.readStatusLine(reader)
            val headers = Http.readHeaders(reader)
            assertEquals(101, status.code)
            val digest = MessageDigest.getInstance("SHA-1").digest((key + WS_GUID).toByteArray())
            assertEquals(Base64.getEncoder().encodeToString(digest), headers.first("Sec-WebSocket-Accept"))

            // What the origin sent right after the handshake is not lost.
            val greeting = ByteArray("server-first\n".length)
            assertEquals(greeting.size, reader.readSome(greeting, 0, greeting.size))
            assertEquals("server-first\n", String(greeting, Charsets.UTF_8))

            val message = "ping through the tunnel".toByteArray()
            client.getOutputStream().write(message)
            client.getOutputStream().flush()
            val got = ByteArray(message.size)
            var read = 0
            while (read < got.size) {
                val n = reader.readSome(got, read, got.size - read)
                assertTrue("connection closed early", n > 0)
                read += n
            }
            assertArrayEquals(message, got)
            assertEquals(listOf(TEST_CLIENT_ID), upgradeOrigin.lastSeen()!!.all("CF-Access-Client-Id"))
            assertEquals(listOf(TEST_SECRET), upgradeOrigin.lastSeen()!!.all("CF-Access-Client-Secret"))
            assertEquals("websocket", upgradeOrigin.lastSeen()!!.first("Upgrade"))
            client.close()
        } finally {
            upgradeOrigin.close()
        }
    }

    private fun handshake(client: Socket): ByteReader {
        val key = Base64.getEncoder().encodeToString("0123456789abcdef".toByteArray())
        client.getOutputStream().write(
            ("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
                "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: $key\r\n\r\n").toByteArray(),
        )
        client.getOutputStream().flush()
        val reader = ByteReader(client.getInputStream())
        assertEquals(101, Http.readStatusLine(reader).code)
        Http.readHeaders(reader)
        readFully(reader, "server-first\n".toByteArray())
        return reader
    }

    private fun readFully(reader: ByteReader, expected: ByteArray) {
        var read = 0
        while (read < expected.size) {
            val n = reader.readSome(expected, read, expected.size - read)
            assertTrue("the tunnel was closed early", n > 0)
            read += n
        }
    }

    private fun roundTrip(client: Socket, reader: ByteReader, message: String) {
        val bytes = message.toByteArray()
        client.getOutputStream().write(bytes)
        client.getOutputStream().flush()
        val got = ByteArray(bytes.size)
        var read = 0
        while (read < got.size) {
            val n = reader.readSome(got, read, got.size - read)
            assertTrue("the tunnel was closed while it was idle", n > 0)
            read += n
        }
        assertArrayEquals(bytes, got)
    }

    @Test
    fun an_idle_tunnel_outlives_the_request_header_timeout() {
        val upgradeOrigin = RawUpgradeOrigin()
        try {
            val proxy = proxyFor(
                "http://127.0.0.1:${upgradeOrigin.port}",
                settings = ProxySettings(headerTimeoutMs = 300),
            )
            val client = rawClient(proxy.port)
            val reader = handshake(client)

            // Quiet for longer than the timeout that guards a request's headers.
            Thread.sleep(1_000)

            roundTrip(client, reader, "still here")
            client.close()
        } finally {
            upgradeOrigin.close()
        }
    }

    @Test
    fun a_tunnel_is_not_cut_by_the_response_header_timeout() {
        val upgradeOrigin = RawUpgradeOrigin()
        try {
            val proxy = proxyFor(
                "http://127.0.0.1:${upgradeOrigin.port}",
                settings = ProxySettings(responseHeaderTimeoutMs = 300),
            )
            val client = rawClient(proxy.port)
            val reader = handshake(client)

            // The origin says nothing for longer than the timeout that guards
            // the response headers.
            Thread.sleep(1_000)

            roundTrip(client, reader, "still here")
            client.close()
        } finally {
            upgradeOrigin.close()
        }
    }

    @Test
    fun a_hang_up_from_the_upstream_reaches_the_caller() {
        val hangUpOrigin = HangUpUpgradeOrigin()
        try {
            val proxy = proxyFor("http://127.0.0.1:${hangUpOrigin.port}")
            val client = Socket("127.0.0.1", proxy.port).apply { soTimeout = 3_000 }
            val key = Base64.getEncoder().encodeToString("0123456789abcdef".toByteArray())
            client.getOutputStream().write(
                ("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: $key\r\n\r\n").toByteArray(),
            )
            client.getOutputStream().flush()
            val reader = ByteReader(client.getInputStream())
            assertEquals(101, Http.readStatusLine(reader).code)
            Http.readHeaders(reader)

            // The origin hung up right after the handshake: the caller has to
            // see the end of the stream instead of waiting for its own timeout.
            val buffer = ByteArray(64)
            assertEquals("the caller still sees an open tunnel", -1, reader.readSome(buffer, 0, buffer.size))
            client.close()
        } finally {
            hangUpOrigin.close()
        }
    }

    @Test
    fun the_upstream_base_path_is_prefixed_and_its_query_is_not_leaked() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api?ignored=1")

        val got = call(proxy.port, path = "/echo?keep=2").echo()

        assertEquals("/api/echo", got.getString("path"))
        assertEquals("keep=2", got.getString("query"))
    }

    @Test
    fun an_unreachable_upstream_is_a_502() {
        val proxy = proxyFor("http://127.0.0.1:1")

        val connection = call(proxy.port)

        assertEquals(502, connection.responseCode)
        assertEquals("cfproxy: upstream request failed\n", connection.body().toString(Charsets.UTF_8))
    }

    @Test
    fun a_malformed_request_is_a_400() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")
        val client = rawClient(proxy.port)

        client.getOutputStream().write("garbage\r\n\r\n".toByteArray())
        client.getOutputStream().flush()
        val reader = ByteReader(client.getInputStream())

        assertEquals(400, Http.readStatusLine(reader).code)
        client.close()
    }

    @Test
    fun connect_is_not_supported() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")
        val client = rawClient(proxy.port)

        client.getOutputStream().write("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray())
        client.getOutputStream().flush()
        val reader = ByteReader(client.getInputStream())

        assertEquals(405, Http.readStatusLine(reader).code)
        client.close()
    }

    @Test
    fun a_second_request_on_the_same_connection_is_served() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")
        val client = rawClient(proxy.port)

        client.getOutputStream().write(
            "GET /echo?one HTTP/1.1\r\nHost: local\r\n\r\nGET /echo?two HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"
                .toByteArray(),
        )
        client.getOutputStream().flush()
        val reader = ByteReader(client.getInputStream())
        val queries = mutableListOf<String>()
        repeat(2) {
            val status = Http.readStatusLine(reader)
            val headers = Http.readHeaders(reader)
            assertEquals(200, status.code)
            val body = ByteArrayOutputStream()
            Http.copyFixed(reader, body, headers.first("Content-Length")!!.toLong())
            queries += JSONObject(body.toString("UTF-8")).getString("query")
        }
        assertEquals(listOf("one", "two"), queries)
        client.close()
    }

    @Test
    fun a_pooled_upstream_connection_that_went_stale_is_retried_once() {
        val flaky = FlakyOrigin()
        try {
            val proxy = proxyFor("http://127.0.0.1:${flaky.port}")

            val first = call(proxy.port, path = "/one")
            assertEquals(200, first.responseCode)
            assertEquals("one", first.body().toString(Charsets.UTF_8))
            Thread.sleep(200) // the origin hangs up on the pooled connection

            val second = call(proxy.port, path = "/two")

            assertEquals(200, second.responseCode)
            assertEquals("two", second.body().toString(Charsets.UTF_8))
            assertEquals(2, flaky.connections.get())
        } finally {
            flaky.close()
        }
    }

    @Test
    fun requests_are_logged_when_logging_is_on() {
        val lines = CopyOnWriteArrayList<String>()
        val proxy = proxyFor(
            "http://127.0.0.1:${edge.port}/api",
            settings = ProxySettings(logRequests = true),
            log = { line -> lines += line },
        )

        call(proxy.port, path = "/echo?q=1").body()
        val deadline = System.currentTimeMillis() + 5_000
        while (lines.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(10)

        assertEquals(1, lines.size)
        val parts = lines[0].split(" ")
        assertEquals("127.0.0.1:${proxy.port}", parts[0])
        assertEquals("GET", parts[2])
        assertEquals("/api/echo?q=1", parts[3])
        assertEquals("200", parts[4])
        assertTrue(lines[0], parts[5].endsWith("B"))
    }

    @Test
    fun nothing_is_logged_when_logging_is_off() {
        val lines = CopyOnWriteArrayList<String>()
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api", log = { line -> lines += line })

        call(proxy.port).body()

        assertEquals(emptyList<String>(), lines.toList())
    }

    @Test
    fun nothing_is_left_bound_when_one_port_cannot_be_bound() {
        val taken = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val free = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val freePort = free.localPort
        free.close()
        try {
            val routes = listOf(
                Route(Routes.LOOPBACK, freePort, Routes.parseUpstream("a.example.com"), "id", "secret"),
                Route(Routes.LOOPBACK, taken.localPort, Routes.parseUpstream("b.example.com"), "id", "secret"),
            )

            assertThrows(IOException::class.java) { Proxy.start(routes, ProxySettings(), ProxyLog { }) }

            // The first route's port is free again: nothing was left behind.
            ServerSocket(freePort, 1, InetAddress.getLoopbackAddress()).close()
        } finally {
            taken.close()
        }
    }

    @Test
    fun a_stopped_server_frees_its_port() {
        val proxy = proxyFor("http://127.0.0.1:${edge.port}/api")
        val port = proxy.port

        proxy.close()

        ServerSocket(port, 1, InetAddress.getLoopbackAddress()).close()
    }
}
