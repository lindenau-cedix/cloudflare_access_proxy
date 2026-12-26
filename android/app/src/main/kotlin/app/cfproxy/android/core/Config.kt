package app.cfproxy.android.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener

/** Routes as JSON, in the shape `cfproxy -config` reads. */
object Config {

    private val ROUTE_FIELDS = listOf(
        "listen", "upstream", "client_id", "client_secret", "client_id_env", "client_secret_env",
    )

    /**
     * Reads routes from a JSON document:
     *
     *     {"routes": [
     *       {"listen": "127.0.0.1:8080", "upstream": "https://a.example.com"},
     *       {"listen": "127.0.0.1:8081", "upstream": "https://b.example.com",
     *        "client_id": "b-id", "client_secret": "b-secret"}
     *     ]}
     *
     * Unknown fields are rejected so a typo in a credential name does not pass
     * silently.
     */
    fun parse(text: String): List<RouteSpec> {
        val tokener = JSONTokener(text)
        val root = try {
            tokener.nextValue()
        } catch (e: JSONException) {
            throw IllegalArgumentException("parse config: ${e.message}")
        }
        if (tokener.nextClean() != Char(0)) {
            throw IllegalArgumentException("parse config: unexpected content after the JSON object")
        }
        if (root !is JSONObject) throw IllegalArgumentException("parse config: the top level must be an object")
        for (key in root.keys()) {
            if (key != "routes") throw IllegalArgumentException("parse config: unknown field \"$key\"")
        }
        val routes = root.opt("routes")
        if (routes == null) throw IllegalArgumentException("parse config: no routes")
        if (routes !is JSONArray) throw IllegalArgumentException("parse config: routes must be an array")
        if (routes.length() == 0) throw IllegalArgumentException("parse config: no routes")

        val specs = mutableListOf<RouteSpec>()
        for (index in 0 until routes.length()) {
            val where = "route ${index + 1}"
            val route = routes.opt(index)
            if (route !is JSONObject) throw IllegalArgumentException("parse config: $where must be an object")
            val values = mutableMapOf<String, String>()
            for (key in route.keys()) {
                if (key !in ROUTE_FIELDS) {
                    throw IllegalArgumentException("parse config: unknown field \"$key\" in $where")
                }
                val value = route.opt(key)
                if (value !is String) {
                    throw IllegalArgumentException("parse config: $where: $key must be a string")
                }
                values[key] = value
            }
            specs += RouteSpec(
                listen = values["listen"] ?: "",
                upstream = values["upstream"] ?: "",
                clientId = values["client_id"] ?: "",
                clientSecret = values["client_secret"] ?: "",
                clientIdEnv = values["client_id_env"] ?: "",
                clientSecretEnv = values["client_secret_env"] ?: "",
            )
        }
        return specs
    }

    /** Renders routes in the same shape, secrets included. */
    fun render(routes: List<Route>): String {
        val array = JSONArray()
        for (route in routes) {
            array.put(
                JSONObject()
                    .put("listen", route.listen)
                    .put("upstream", route.upstream.toString())
                    .put("client_id", route.clientId)
                    .put("client_secret", route.clientSecret),
            )
        }
        return JSONObject().put("routes", array).toString(2) + "\n"
    }
}
