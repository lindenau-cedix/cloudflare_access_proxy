package app.cfproxy.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class SanitizeTest {

    private fun headers(vararg entries: Pair<String, String>) = Headers(entries.toList())

    private fun Headers.wire(): String {
        val out = ByteArrayOutputStream()
        writeTo(out)
        return out.toString("UTF-8")
    }

    @Test
    fun lookup_ignores_case_and_keeps_every_value() {
        val h = headers("X-A" to "1", "x-a" to "2", "Host" to "local")

        assertEquals("1", h.first("X-a"))
        assertEquals(listOf("1", "2"), h.all("X-A"))
        assertEquals("local", h.first("HOST"))
        assertNull(h.first("X-B"))
    }

    @Test
    fun the_token_is_set_and_the_host_rewritten() {
        val sanitized = Sanitize.request(
            headers("Host" to "127.0.0.1:8080", "X-Custom" to "kept"),
            "app.example.com",
            "id.access",
            "secret",
        )

        assertEquals("app.example.com", sanitized.first("Host"))
        assertEquals("id.access", sanitized.first("CF-Access-Client-Id"))
        assertEquals("secret", sanitized.first("CF-Access-Client-Secret"))
        assertEquals("kept", sanitized.first("X-Custom"))
    }

    @Test
    fun headers_a_caller_made_up_cannot_override_the_token_or_forge_an_identity() {
        val sanitized = Sanitize.request(
            headers(
                "CF-Access-Client-Id" to "attacker-id",
                "CF-Access-Client-Secret" to "attacker-secret",
                "Cf-Access-Jwt-Assertion" to "forged.jwt",
                "Cf-Access-Authenticated-User-Email" to "attacker@example.com",
                "Cookie" to "CF_Authorization=forged; other=keep",
            ),
            "app.example.com",
            "id.access",
            "secret",
        )

        assertEquals(listOf("id.access"), sanitized.all("CF-Access-Client-Id"))
        assertEquals(listOf("secret"), sanitized.all("CF-Access-Client-Secret"))
        assertEquals(emptyList<String>(), sanitized.all("Cf-Access-Jwt-Assertion"))
        assertEquals(emptyList<String>(), sanitized.all("Cf-Access-Authenticated-User-Email"))
        assertEquals(listOf("other=keep"), sanitized.all("Cookie"))
    }

    @Test
    fun forwarded_hints_from_a_caller_are_dropped() {
        val sanitized = Sanitize.request(
            headers(
                "X-Forwarded-For" to "203.0.113.9",
                "X-Forwarded-Host" to "evil.example",
                "X-Forwarded-Proto" to "https",
                "Forwarded" to "for=203.0.113.9",
            ),
            "app.example.com",
            "id",
            "secret",
        )

        for (name in Sanitize.FORWARDED_HEADERS) {
            assertEquals(name, emptyList<String>(), sanitized.all(name))
        }
    }

    @Test
    fun only_the_access_cookie_goes_and_the_rest_of_the_cookies_stay() {
        val removed = Sanitize.removeCookie(
            headers("Cookie" to "a=1; CF_Authorization=forged; b=2", "Cookie" to "c=3"),
            Sanitize.ACCESS_COOKIE,
        )
        assertEquals(listOf("a=1; b=2; c=3"), removed.all("Cookie"))

        val empty = Sanitize.removeCookie(headers("Cookie" to "CF_Authorization=only"), Sanitize.ACCESS_COOKIE)
        assertEquals(emptyList<String>(), empty.all("Cookie"))
    }

    @Test
    fun alt_svc_is_dropped_from_responses_and_the_rest_stays() {
        val sanitized = Sanitize.response(
            headers("Alt-Svc" to "h3=\":443\"; ma=86400", "X-Kept" to "yes", "Content-Type" to "text/plain"),
        )

        assertNull(sanitized.first("Alt-Svc"))
        assertEquals("yes", sanitized.first("X-Kept"))
        assertEquals("text/plain", sanitized.first("Content-Type"))
    }

    @Test
    fun headers_are_written_with_their_original_names() {
        assertEquals("X-Custom: kept\r\nHost: local\r\n", headers("X-Custom" to "kept", "Host" to "local").wire())
    }

    @Test
    fun removing_and_setting_replace_every_value_of_a_name() {
        val h = headers("A" to "1", "a" to "2", "B" to "3")

        assertEquals(listOf("B" to "3"), h.remove("A").entries())
        assertEquals(listOf("A" to "9", "B" to "3"), headers("A" to "1", "a" to "2", "B" to "3").set("A", "9").entries())
        assertEquals(listOf("B" to "3", "A" to "9"), headers("B" to "3").set("A", "9").entries())
    }
}
