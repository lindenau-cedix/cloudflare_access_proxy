package app.cfproxy.android.core

/** Turns an upstream answer into a verdict and says whether the edge refused the service token. */
object Classify {

    data class Verdict(val text: String, val rejected: Boolean)

    /**
     * The split between "the edge said no" and "the origin said no" rests on
     * the status plus the shape of the body, because the proxy cannot ask
     * Cloudflare what it decided.
     */
    fun classify(status: Int, headers: Headers, body: ByteArray): Verdict {
        val lower = String(body, Charsets.UTF_8).lowercase()
        val html = headers.first("Content-Type")?.lowercase()?.contains("text/html") == true
        val fromEdge = headers.first("Cf-Ray") != null
        val edgePage = html && fromEdge && (lower.contains("cloudflare") || lower.contains("access"))
        val location = headers.first("Location") ?: ""

        return when {
            status in 200..299 ->
                Verdict("Access accepted the service token and the origin answered.", false)

            status in 300..399 -> when {
                location.contains("cloudflareaccess.com") || location.contains("/cdn-cgi/access/login") ->
                    Verdict(
                        "Access sent the request to its login page: no policy of this application admits " +
                            "the service token (the policy action has to be Service Auth).",
                        true,
                    )
                location.isEmpty() ->
                    Verdict("Access accepted the service token; the answer is a redirect without a Location header.", false)
                else ->
                    Verdict("Access accepted the service token; the origin redirected to $location.", false)
            }

            (status == 403 || status == 401) && edgePage ->
                Verdict(
                    "Access rejected the service token at the edge ($status): the Client ID or Secret " +
                        "is wrong, revoked or expired, or no policy admits this service token.",
                    true,
                )

            status == 403 ->
                Verdict("403 without a Cloudflare error page: Access let the request through and the origin refused it.", false)

            status == 401 ->
                Verdict(
                    "Access accepted the service token; the origin itself refused the request (401). " +
                        "The proxy adds no origin credentials, so the origin must not require its own.",
                    false,
                )

            edgePage ->
                Verdict(
                    "Cloudflare answered $status with its own error page, so the request did not reach " +
                        "the origin: check the hostname of the upstream.",
                    false,
                )

            else -> Verdict("Access let the request through; the origin answered $status.", false)
        }
    }
}
