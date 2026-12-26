package app.cfproxy.android.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The per-route check, against a stand-in edge that answers like each failure. */
class CheckerTest {

    private lateinit var origin: TestOrigin
    private lateinit var edge: TestEdge
    private val checker = Checker(ProxySettings())

    @Before
    fun setUp() {
        origin = TestOrigin()
        edge = TestEdge(origin, "service-auth")
    }

    @After
    fun tearDown() {
        edge.close()
        origin.close()
    }

    private fun route(secret: String = TEST_SECRET, upstream: String = "http://127.0.0.1:${edge.port}/api") =
        Route(Routes.LOOPBACK, 8080, Routes.parseUpstream(upstream), TEST_CLIENT_ID, secret)

    @Test
    fun an_accepted_token_is_reported_with_the_edge_ray() {
        val report = checker.check(route(), "/echo")

        assertNull(report.error)
        assertEquals("200 OK", report.status)
        assertEquals("mockray-pass (answered by Cloudflare)", report.cfRay)
        assertEquals("application/json", report.contentType)
        assertTrue(report.verdict, report.verdict.contains("accepted"))
        assertFalse(report.rejected)
        assertEquals("http://127.0.0.1:${edge.port}/api/echo", report.target)
    }

    @Test
    fun a_rejected_token_is_reported_as_refused() {
        val report = checker.check(route(secret = "wrong-secret"), "/echo")

        assertNull(report.error)
        assertEquals("403 Forbidden", report.status)
        assertTrue(report.verdict, report.verdict.contains("rejected"))
        assertTrue(report.rejected)
        assertEquals(0, origin.hits.get())
    }

    @Test
    fun a_login_redirect_is_reported_as_refused() {
        edge.close()
        edge = TestEdge(origin, "identity")

        val report = checker.check(route(), "/echo")

        assertEquals("302 Found", report.status)
        assertTrue(report.verdict, report.verdict.contains("login page"))
        assertTrue(report.rejected)
    }

    @Test
    fun an_origin_refusal_is_not_the_edge_refusing() {
        val report = checker.check(route(), "/auth")

        assertEquals("401 Unauthorized", report.status)
        assertTrue(report.verdict, report.verdict.contains("origin itself refused"))
        assertFalse(report.rejected)
    }

    @Test
    fun the_check_path_is_joined_to_the_base_path() {
        val report = checker.check(route(), "/empty")

        assertEquals(204, report.code)
        assertEquals("http://127.0.0.1:${edge.port}/api/empty", report.target)
    }

    @Test
    fun an_unreachable_route_is_an_error_and_not_a_verdict() {
        val report = checker.check(route(upstream = "http://127.0.0.1:1"))

        assertNotNull(report.error)
        assertNull(report.status)
        assertFalse(report.rejected)
    }

    @Test
    fun the_default_check_path_is_the_root() {
        val report = checker.check(route())

        assertEquals("http://127.0.0.1:${edge.port}/api/", report.target)
    }
}
