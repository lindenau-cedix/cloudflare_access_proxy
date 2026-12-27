package app.cfproxy.android.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** A message that is not valid HTTP. */
class HttpException(message: String) : Exception(message)

data class RequestLine(val method: String, val target: String, val version: String)

data class StatusLine(val version: String, val code: Int, val reason: String)

/**
 * Reads bytes from a socket with a buffer that belongs to the proxy, so bytes
 * that follow the headers are never lost and can be handed on as the body (or
 * to a tunnel).
 */
class ByteReader(private val input: InputStream, size: Int = 16 * 1024) {

    private val buffer = ByteArray(size)
    private var pos = 0
    private var limit = 0

    fun read(): Int {
        if (pos >= limit && !fill()) return -1
        return buffer[pos++].toInt() and 0xff
    }

    /** Reads up to [len] bytes; fewer only at the end of the stream. */
    fun readSome(dst: ByteArray, off: Int, len: Int): Int {
        if (len <= 0) return 0
        if (pos >= limit && !fill()) return -1
        val n = minOf(len, limit - pos)
        System.arraycopy(buffer, pos, dst, off, n)
        pos += n
        return n
    }

    /** Writes what is already buffered, for a tunnel that takes over the stream. */
    fun drainBufferedTo(out: OutputStream) {
        if (pos < limit) {
            out.write(buffer, pos, limit - pos)
            pos = limit
        }
    }

    /**
     * One line without its line break, or null at a clean end of the stream.
     * A bare LF ends a line as well.
     */
    fun readLine(max: Int): String? {
        val line = StringBuilder()
        while (true) {
            val b = read()
            if (b < 0) {
                if (line.isEmpty()) return null
                throw HttpException("the line ended without a line break")
            }
            if (b == '\n'.code) {
                if (line.isNotEmpty() && line[line.length - 1] == '\r') line.setLength(line.length - 1)
                return line.toString()
            }
            if (line.length >= max) throw HttpException("a line is longer than $max characters")
            line.append(b.toChar())
        }
    }

    private fun fill(): Boolean {
        pos = 0
        limit = input.read(buffer)
        return limit > 0
    }
}

/** The parts of HTTP/1.1 the proxy needs to pass a message through untouched. */
object Http {

    const val MAX_LINE = 64 * 1024
    const val MAX_HEADERS = 100
    const val MAX_HEADER_BYTES = 64 * 1024
    private const val COPY_BUFFER = 32 * 1024

    fun readRequestLine(reader: ByteReader): RequestLine? {
        val line = reader.readLine(MAX_LINE) ?: return null
        val parts = line.split(" ")
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty() || !parts[2].startsWith("HTTP/")) {
            throw HttpException("malformed request line")
        }
        return RequestLine(parts[0], parts[1], parts[2])
    }

    fun readStatusLine(reader: ByteReader): StatusLine {
        val line = reader.readLine(MAX_LINE) ?: throw HttpException("the upstream closed before answering")
        val first = line.indexOf(' ')
        if (first <= 0) throw HttpException("malformed status line")
        val version = line.substring(0, first)
        val rest = line.substring(first + 1)
        val second = rest.indexOf(' ')
        val codeText = if (second < 0) rest else rest.substring(0, second)
        val reason = if (second < 0) "" else rest.substring(second + 1)
        val code = codeText.toIntOrNull()
        if (!version.startsWith("HTTP/") || code == null || code !in 100..599) {
            throw HttpException("malformed status line")
        }
        return StatusLine(version, code, reason)
    }

    fun readHeaders(reader: ByteReader): Headers {
        val headers = Headers()
        var count = 0
        var bytes = 0
        while (true) {
            val line = reader.readLine(MAX_LINE) ?: throw HttpException("the headers ended without a blank line")
            if (line.isEmpty()) return headers
            val colon = line.indexOf(':')
            if (colon <= 0) throw HttpException("malformed header line")
            count++
            bytes += line.length + 2
            if (count > MAX_HEADERS || bytes > MAX_HEADER_BYTES) throw HttpException("too many headers")
            headers.add(line.substring(0, colon).trimEnd(), line.substring(colon + 1).trim())
        }
    }

    /** Copies exactly [length] bytes; fewer means the sender hung up early. */
    fun copyFixed(reader: ByteReader, out: OutputStream, length: Long): Long {
        val buffer = ByteArray(COPY_BUFFER)
        var left = length
        while (left > 0) {
            val n = reader.readSome(buffer, 0, minOf(buffer.size.toLong(), left).toInt())
            if (n < 0) break
            out.write(buffer, 0, n)
            left -= n
        }
        return length - left
    }

    /** Copies a chunked body verbatim and returns the number of data bytes. */
    fun copyChunked(reader: ByteReader, out: OutputStream): Long {
        var data = 0L
        while (true) {
            val line = reader.readLine(1024) ?: throw HttpException("the chunked body ended early")
            out.write("$line\r\n".toByteArray(Charsets.ISO_8859_1))
            val size = line.substringBefore(';').trim().toLongOrNull(16)
                ?: throw HttpException("malformed chunk size")
            if (size < 0) throw HttpException("malformed chunk size")
            if (size == 0L) {
                while (true) {
                    val trailer = reader.readLine(MAX_LINE)
                        ?: throw HttpException("the chunked body ended early")
                    out.write("$trailer\r\n".toByteArray(Charsets.ISO_8859_1))
                    if (trailer.isEmpty()) return data
                }
            }
            if (copyFixed(reader, out, size) != size) throw HttpException("the chunked body ended early")
            data += size
            if (reader.readLine(2) != "") throw HttpException("malformed chunk")
            out.write("\r\n".toByteArray(Charsets.ISO_8859_1))
        }
    }

    /** Copies until the sender closes the connection. */
    fun copyUntilEof(reader: ByteReader, out: OutputStream): Long {
        val buffer = ByteArray(COPY_BUFFER)
        var total = 0L
        while (true) {
            val n = reader.readSome(buffer, 0, buffer.size)
            if (n < 0) return total
            out.write(buffer, 0, n)
            total += n
        }
    }

    /** Copies a stream until it ends or fails; for tunnels. */
    fun pump(input: InputStream, out: OutputStream) {
        val buffer = ByteArray(COPY_BUFFER)
        while (true) {
            val n = try {
                input.read(buffer)
            } catch (e: IOException) {
                return
            }
            if (n < 0) return
            try {
                out.write(buffer, 0, n)
                out.flush()
            } catch (e: IOException) {
                return
            }
        }
    }

    /** The same for a reader that still holds buffered bytes. */
    fun pump(reader: ByteReader, out: OutputStream) {
        val buffer = ByteArray(COPY_BUFFER)
        while (true) {
            val n = try {
                reader.readSome(buffer, 0, buffer.size)
            } catch (e: IOException) {
                return
            }
            if (n < 0) return
            try {
                out.write(buffer, 0, n)
                out.flush()
            } catch (e: IOException) {
                return
            }
        }
    }
}
