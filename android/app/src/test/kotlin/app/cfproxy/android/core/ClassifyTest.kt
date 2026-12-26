package app.cfproxy.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The verdicts of `cfproxy -check`, ported case by case. */
class ClassifyTest {

    private fun verdict(status: Int, vararg headers: Pair<String, String>, body: String = ""): Classify.Verdict =
        Classify.classify(status, Headers(headers.toList()), body.toByteArray())

    @Test
    fun an_answer_from_the_origin_means_access_accepted_the_token() {
        val v = verdict(200, "Cf-Ray" to "r")

        assertFalse(v.rejected)
        assertTrue(v.text, v.text.contains("accepted"))
    }

    @Test
    fun a_cloudflare_error_page_on_401_or_403_means_the_token_was_rejected() {
        for (status in listOf(401, 403)) {
            val v = verdict(
                status,
                "Cf-Ray" to "r",
                "Content-Type" to "text/html",
                body = "<html>Cloudflare Access</html>",
            )

            assertTrue("status $status", v.rejected)
            assertTrue(v.text, v.text.contains("rejected"))
        }
    }

    @Test
    fun a_403_or_401_from_the_origin_is_not_the_edge_refusing() {
        val forbidden = verdict(403, "Content-Type" to "application/json", body = """{"error":"forbidden"}""")
        assertFalse(forbidden.rejected)
        assertTrue(forbidden.text, forbidden.text.contains("origin"))

        val unauthorized = verdict(401, "Content-Type" to "application/json", body = """{"error":"unauthorized"}""")
        assertFalse(unauthorized.rejected)
        assertTrue(unauthorized.text, unauthorized.text.contains("origin itself refused"))
    }

    @Test
    fun a_redirect_to_the_login_page_means_no_service_auth_policy() {
        val v = verdict(302, "Location" to "https://team.cloudflareaccess.com/cdn-cgi/access/login/x")

        assertTrue(v.rejected)
        assertTrue(v.text, v.text.contains("login page"))
    }

    @Test
    fun a_redirect_from_the_origin_is_just_passed_on() {
        val v = verdict(302, "Location" to "/elsewhere")

        assertFalse(v.rejected)
        assertTrue(v.text, v.text.contains("origin redirected"))

        val withoutLocation = verdict(302)
        assertFalse(withoutLocation.rejected)
        assertTrue(withoutLocation.text, withoutLocation.text.contains("redirect without a Location"))
    }

    @Test
    fun a_cloudflare_error_page_on_another_status_means_the_hostname_may_be_wrong() {
        val v = verdict(502, "Cf-Ray" to "r", "Content-Type" to "text/html", body = "<html>cloudflare</html>")

        assertFalse(v.rejected)
        assertTrue(v.text, v.text.contains("Cloudflare answered"))
    }

    @Test
    fun any_other_status_is_the_origin_answering() {
        val v = verdict(404, "Content-Type" to "application/json", body = """{"error":"not found"}""")

        assertFalse(v.rejected)
        assertTrue(v.text, v.text.contains("origin answered"))
    }

    @Test
    fun the_verdict_is_the_same_for_the_status_line_of_a_real_answer() {
        // A 200 that carries no Cf-Ray still counts as accepted.
        assertEquals(false, verdict(204).rejected)
    }
}
