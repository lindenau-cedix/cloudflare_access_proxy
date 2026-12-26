package app.cfproxy.android

import android.content.Context
import app.cfproxy.android.core.Config
import app.cfproxy.android.core.Route
import app.cfproxy.android.core.RouteSpec
import app.cfproxy.android.core.Routes
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** A route as the app keeps it; its secret lives in the [SecretStore]. */
data class StoredRoute(val id: String, val listen: String, val upstream: String, val clientId: String)

/** The routes and the settings, in SharedPreferences. */
class RouteStore(context: Context) {

    private val prefs = context.getSharedPreferences("cfproxy", Context.MODE_PRIVATE)
    private val secrets = SecretStore(context)

    var logRequests: Boolean
        get() = prefs.getBoolean(KEY_LOG, false)
        set(value) = prefs.edit().putBoolean(KEY_LOG, value).apply()

    fun all(): List<StoredRoute> {
        val array = try {
            JSONArray(prefs.getString(KEY_ROUTES, "[]"))
        } catch (e: Exception) {
            JSONArray()
        }
        return (0 until array.length()).mapNotNull { index ->
            val item = array.optJSONObject(index) ?: return@mapNotNull null
            StoredRoute(
                id = item.optString("id"),
                listen = item.optString("listen"),
                upstream = item.optString("upstream"),
                clientId = item.optString("client_id"),
            )
        }
    }

    /** Null when the route has no secret, or one that can no longer be read. */
    fun secretOf(id: String): String? = secrets.get(id)

    /** Adds or replaces a route; a null [secret] keeps the stored one. */
    fun save(route: StoredRoute, secret: String?) {
        val routes = all().filterNot { it.id == route.id }.toMutableList()
        routes += route
        persist(routes)
        if (secret != null) secrets.put(route.id, secret)
    }

    fun delete(id: String) {
        persist(all().filterNot { it.id == id })
        secrets.remove(id)
    }

    /**
     * The routes as the proxy runs them. Throws [IllegalArgumentException] with
     * a message for the screen when one of them is not usable.
     */
    fun resolved(): List<Route> {
        val stored = all()
        val specs = stored.map { route ->
            RouteSpec(route.listen, route.upstream, route.clientId, secrets.get(route.id) ?: "")
        }
        return Routes.build(specs)
    }

    /** Replaces every route with the ones in a `routes.json` document. */
    fun import(text: String): Int {
        val routes = Routes.build(Config.parse(text))
        val stored = routes.map { route ->
            val id = UUID.randomUUID().toString()
            secrets.put(id, route.clientSecret)
            StoredRoute(id, route.listen, route.upstream.toString(), route.clientId)
        }
        persist(stored)
        // Secrets of routes that are gone are not kept around.
        val ids = stored.map { it.id }.toSet()
        secrets.ids().filterNot { it in ids }.forEach { secrets.remove(it) }
        return stored.size
    }

    /** The routes as a `routes.json` document, secrets included. */
    fun export(): String = Config.render(resolved())

    private fun persist(routes: List<StoredRoute>) {
        val array = JSONArray()
        for (route in routes) {
            array.put(
                JSONObject()
                    .put("id", route.id)
                    .put("listen", route.listen)
                    .put("upstream", route.upstream)
                    .put("client_id", route.clientId),
            )
        }
        prefs.edit().putString(KEY_ROUTES, array.toString()).apply()
    }

    private companion object {
        const val KEY_ROUTES = "routes"
        const val KEY_LOG = "log_requests"
    }
}
