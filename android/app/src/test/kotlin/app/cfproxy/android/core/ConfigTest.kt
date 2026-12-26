package app.cfproxy.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigTest {

    @Test
    fun a_routes_file_is_parsed() {
        val specs = Config.parse(
            """
            {
              "routes": [
                {"listen": "127.0.0.1:8080", "upstream": "https://a.example.com"},
                {"listen": "127.0.0.1:8081", "upstream": "https://b.example.com",
                 "client_id_env": "B_ID", "client_secret_env": "B_SECRET"},
                {"listen": "127.0.0.1:8082", "upstream": "https://c.example.com",
                 "client_id": "c-id", "client_secret": "c-secret"}
              ]
            }
            """.trimIndent(),
        )

        assertEquals(3, specs.size)
        assertEquals("127.0.0.1:8081", specs[1].listen)
        assertEquals("B_ID", specs[1].clientIdEnv)
        assertEquals("B_SECRET", specs[1].clientSecretEnv)
        assertEquals("c-id", specs[2].clientId)
        assertEquals("c-secret", specs[2].clientSecret)
    }

    @Test
    fun files_that_are_not_a_route_list_are_refused() {
        val cases = listOf(
            "unknown field" to """{"routes":[{"listen":"127.0.0.1:8080","upstream":"a","clinet_id":"x"}]}""",
            "unknown field" to """{"route":[]}""",
            "no routes" to """{"routes":[]}""",
            "no routes" to "{}",
            "parse config" to """{"routes":""",
            "parse config" to """{"routes":"x"}""",
            "parse config" to """{"routes":[1]}""",
            "parse config" to """{"routes":[{"listen":1}]}""",
            "unexpected content" to """{"routes":[{"listen":"127.0.0.1:8080","upstream":"a"}]} {}""",
        )
        for ((want, text) in cases) {
            val error = assertThrows(IllegalArgumentException::class.java) { Config.parse(text) }
            assertTrue("error = ${error.message}, want it to mention \"$want\"", error.message!!.contains(want))
        }
    }

    @Test
    fun routes_are_rendered_in_the_same_shape() {
        val routes = Routes.build(
            listOf(
                RouteSpec("127.0.0.1:8080", "https://a.example.com", clientId = "a-id", clientSecret = "a-secret"),
                RouteSpec("127.0.0.1:8081", "b.example.com", clientId = "b-id", clientSecret = "b-secret"),
            ),
        )

        val text = Config.render(routes)

        assertTrue(text, text.contains("\"listen\": \"127.0.0.1:8080\""))
        assertTrue(text, text.contains("\"upstream\": \"https://a.example.com\""))
        val back = Config.parse(text)
        assertEquals(listOf("127.0.0.1:8080", "127.0.0.1:8081"), back.map { it.listen })
        assertEquals(listOf("a-id", "b-id"), back.map { it.clientId })
        assertEquals(listOf("a-secret", "b-secret"), back.map { it.clientSecret })
        assertEquals("https://b.example.com", back[1].upstream)
    }
}
