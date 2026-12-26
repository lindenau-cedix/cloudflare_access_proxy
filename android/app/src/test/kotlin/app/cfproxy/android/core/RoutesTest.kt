package app.cfproxy.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutesTest {

    @Test
    fun a_bare_host_gets_https() {
        assertEquals("https://app.example.com", Routes.parseUpstream("app.example.com").toString())
        assertEquals("https://app.example.com", Routes.parseUpstream("https://app.example.com").toString())
        assertEquals("https://app.example.com", Routes.parseUpstream("https://app.example.com/").toString())
    }

    @Test
    fun a_base_path_is_kept_without_its_trailing_slash() {
        assertEquals("https://app.example.com/api", Routes.parseUpstream("https://app.example.com/api/").toString())
        assertEquals("/api", Routes.parseUpstream("https://app.example.com/api/").basePath)
    }

    @Test
    fun surroundings_are_trimmed_and_query_and_fragment_are_dropped() {
        assertEquals("http://127.0.0.1:9000/base", Routes.parseUpstream(" http://127.0.0.1:9000/base ").toString())
        assertEquals("https://app.example.com", Routes.parseUpstream("https://app.example.com?x=1#f").toString())
    }

    @Test
    fun the_host_header_carries_a_port_only_when_it_is_not_the_default() {
        assertEquals("app.example.com", Routes.parseUpstream("https://app.example.com").hostHeader)
        assertEquals("app.example.com", Routes.parseUpstream("http://app.example.com").hostHeader)
        assertEquals("app.example.com:8443", Routes.parseUpstream("https://app.example.com:8443").hostHeader)
        assertEquals("127.0.0.1:9000", Routes.parseUpstream("http://127.0.0.1:9000").hostHeader)
    }

    @Test
    fun upstreams_that_are_not_usable_are_refused() {
        for (raw in listOf("", "   ", "ftp://app.example.com", "https://", "https://user:pass@app.example.com")) {
            val error = assertThrows(IllegalArgumentException::class.java) { Routes.parseUpstream(raw) }
            assertTrue("error for ${raw.trim()}: ${error.message}", error.message!!.isNotBlank())
        }
    }

    @Test
    fun only_loopback_listen_addresses_are_accepted() {
        assertEquals(Routes.LOOPBACK to 8080, Routes.parseListen("127.0.0.1:8080"))
        assertEquals(Routes.LOOPBACK to 8080, Routes.parseListen(" localhost:8080 "))
        for (raw in listOf("0.0.0.0:8080", "192.168.1.5:8080", "[::]:8080")) {
            val error = assertThrows(IllegalArgumentException::class.java) { Routes.parseListen(raw) }
            assertTrue(error.message, error.message!!.contains("loopback"))
        }
    }

    @Test
    fun a_listen_address_without_a_usable_port_is_refused() {
        for (raw in listOf("8080", "127.0.0.1", "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:http")) {
            val error = assertThrows(IllegalArgumentException::class.java) { Routes.parseListen(raw) }
            assertTrue("error for $raw: ${error.message}", error.message!!.contains("invalid listen address"))
        }
    }

    @Test
    fun routes_are_built_with_their_credentials() {
        val routes = Routes.build(
            listOf(
                RouteSpec("127.0.0.1:8080", "a.example.com", clientId = "a-id.access", clientSecret = "a-secret"),
                RouteSpec(
                    "localhost:8081", "https://b.example.com/base/",
                    clientId = "b-id.access", clientSecret = "b-secret",
                ),
            ),
        )

        assertEquals(2, routes.size)
        assertEquals("https://a.example.com", routes[0].upstream.toString())
        assertEquals("a-id.access", routes[0].clientId)
        assertEquals("https://b.example.com/base", routes[1].upstream.toString())
        assertEquals(Routes.LOOPBACK, routes[1].listenHost)
        assertEquals(8081, routes[1].listenPort)
        assertEquals("127.0.0.1:8081", routes[1].listen)
    }

    @Test
    fun routes_that_are_not_usable_are_refused() {
        val ok = RouteSpec("127.0.0.1:8080", "a.example.com", clientId = "id", clientSecret = "secret")
        val cases = listOf(
            "no routes" to emptyList(),
            "listen address is empty" to listOf(ok.copy(listen = "")),
            "invalid listen address" to listOf(ok.copy(listen = "8080")),
            "loopback" to listOf(ok.copy(listen = "0.0.0.0:8080")),
            "already used by route 1" to listOf(ok, ok.copy(upstream = "b.example.com")),
            "scheme must be http or https" to listOf(ok.copy(upstream = "ftp://a.example.com")),
            "client_id is required" to listOf(ok.copy(clientId = "")),
            "client_secret is required" to listOf(ok.copy(clientSecret = " ")),
            "both set" to listOf(ok.copy(clientIdEnv = "B_ID")),
            "not available on Android" to listOf(
                ok.copy(clientId = "", clientSecret = "", clientIdEnv = "B_ID", clientSecretEnv = "B_SECRET"),
            ),
            "route 2" to listOf(ok, ok.copy(listen = "127.0.0.1:8081", upstream = "")),
        )
        for ((want, specs) in cases) {
            val error = assertThrows(IllegalArgumentException::class.java) { Routes.build(specs) }
            assertTrue("error = ${error.message}, want it to mention \"$want\"", error.message!!.contains(want))
        }
    }
}
