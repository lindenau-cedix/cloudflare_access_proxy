package app.cfproxy.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class HttpTest {

    private fun reader(text: String) = ByteReader(ByteArrayInputStream(text.toByteArray()))

    private fun out() = ByteArrayOutputStream()

    @Test
    fun a_request_line_is_parsed() {
        val line = Http.readRequestLine(reader("GET /a/b?c=d HTTP/1.1\r\nHost: x\r\n\r\n"))

        assertEquals("GET", line!!.method)
        assertEquals("/a/b?c=d", line.target)
        assertEquals("HTTP/1.1", line.version)
    }

    @Test
    fun a_clean_end_of_stream_before_a_request_is_no_request() {
        assertNull(Http.readRequestLine(reader("")))
    }

    @Test
    fun a_malformed_request_line_is_refused() {
        for (line in listOf("GET\r\n", "GET /\r\n", " GET / HTTP/1.1\r\n", "GET / HTTP/1.1 extra\r\n")) {
            assertThrows("line: $line", HttpException::class.java) { Http.readRequestLine(reader(line)) }
        }
    }

    @Test
    fun an_overlong_line_is_refused() {
        val long = "GET /" + "a".repeat(Http.MAX_LINE) + " HTTP/1.1\r\n"

        assertThrows(HttpException::class.java) { Http.readRequestLine(reader(long)) }
    }

    @Test
    fun headers_keep_their_order_and_duplicates() {
        val headers = Http.readHeaders(reader("Host: a\r\nX-A: 1\r\nx-a: 2\r\nCookie: c=1\r\n\r\nbody"))

        assertEquals(
            listOf("Host" to "a", "X-A" to "1", "x-a" to "2", "Cookie" to "c=1"),
            headers.entries(),
        )
    }

    @Test
    fun the_body_after_the_headers_is_not_consumed_by_the_header_reader() {
        val input = reader("GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
        Http.readRequestLine(input)
        Http.readHeaders(input)

        val body = out()
        assertEquals(5L, Http.copyFixed(input, body, 5))
        assertEquals("hello", body.toString("UTF-8"))
    }

    @Test
    fun a_header_line_without_a_colon_is_refused() {
        val input = reader("GET / HTTP/1.1\r\nbroken\r\n\r\n")
        Http.readRequestLine(input)

        assertThrows(HttpException::class.java) { Http.readHeaders(input) }
    }

    @Test
    fun too_many_headers_are_refused() {
        val many = (1..Http.MAX_HEADERS + 1).joinToString("") { "X-$it: v\r\n" }
        val input = reader("GET / HTTP/1.1\r\n$many\r\n")
        Http.readRequestLine(input)

        assertThrows(HttpException::class.java) { Http.readHeaders(input) }
    }

    @Test
    fun an_oversized_header_block_is_refused() {
        val big = (1..2000).joinToString("") { "X-$it: ${"v".repeat(100)}\r\n" }
        val input = reader("GET / HTTP/1.1\r\n$big\r\n")
        Http.readRequestLine(input)

        assertThrows(HttpException::class.java) { Http.readHeaders(input) }
    }

    @Test
    fun a_status_line_is_parsed() {
        val status = Http.readStatusLine(reader("HTTP/1.1 403 Forbidden\r\n\r\n"))

        assertEquals("HTTP/1.1", status.version)
        assertEquals(403, status.code)
        assertEquals("Forbidden", status.reason)
    }

    @Test
    fun a_status_line_without_a_reason_phrase_is_accepted() {
        assertEquals("", Http.readStatusLine(reader("HTTP/1.1 204\r\n\r\n")).reason)
    }

    @Test
    fun a_malformed_status_line_is_refused() {
        for (line in listOf("HTTP/1.1\r\n", "HTTP/1.1 abc x\r\n", "200 OK\r\n", "HTTP/1.1 99 x\r\n")) {
            assertThrows("line: $line", HttpException::class.java) { Http.readStatusLine(reader(line)) }
        }
    }

    @Test
    fun a_fixed_length_body_is_copied() {
        val body = out()

        assertEquals(6L, Http.copyFixed(reader("abcdefgh"), body, 6))
        assertEquals("abcdef", body.toString("UTF-8"))
    }

    @Test
    fun a_body_that_ends_early_is_reported_as_short() {
        assertEquals(3L, Http.copyFixed(reader("abc"), out(), 6))
    }

    @Test
    fun a_chunked_body_is_copied_verbatim_and_its_data_counted() {
        val wire = "4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: t\r\n\r\n"
        val body = out()

        assertEquals(9L, Http.copyChunked(reader(wire), body))
        assertEquals(wire, body.toString("UTF-8"))
    }

    @Test
    fun a_chunked_body_that_stops_early_is_refused() {
        assertThrows(HttpException::class.java) { Http.copyChunked(reader("4\r\nWi"), out()) }
        assertThrows(HttpException::class.java) { Http.copyChunked(reader("zz\r\n"), out()) }
    }

    @Test
    fun a_body_without_a_length_is_copied_until_the_end() {
        val body = out()

        assertEquals(5L, Http.copyUntilEof(reader("hello"), body))
        assertEquals("hello", body.toString("UTF-8"))
    }

    @Test
    fun a_large_body_survives_the_buffer_boundaries() {
        val data = ByteArray(1 shl 20) { (it * 7).toByte() }
        val body = out()

        assertEquals(data.size.toLong(), Http.copyFixed(ByteReader(ByteArrayInputStream(data)), body, data.size.toLong()))
        assertArrayEquals(data, body.toByteArray())
    }

    @Test
    fun a_bare_line_feed_is_accepted_as_a_line_end() {
        val input = reader("GET / HTTP/1.0\nHost: x\n\n")
        val line = Http.readRequestLine(input)

        assertEquals("HTTP/1.0", line!!.version)
        assertEquals("x", Http.readHeaders(input).first("Host"))
    }

    @Test
    fun lines_longer_than_the_buffer_are_still_read() {
        val value = "v".repeat(20_000)
        val headers = Http.readHeaders(reader("A: $value\r\n\r\n"))

        assertTrue(headers.first("A")!!.length > 19_000)
    }
}
