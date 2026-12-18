package app.anynear.andp

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The browser engine reports a failed fetch as `Error("Fail to fetch")` and a broken body as a raw JavaScript error:
 * neither is an [Exception]. The client hands both on as [IOException], so that a `catch (e: Exception)` around a
 * request holds in the browser as on a phone.
 */
class FetchFailureTest {
    @Test
    fun failedFetchIsAnIOException() = runTest {
        val x = Credentials(testKey("x"))
        val c = AndpClient.forUrl("https://relay.example.net", HttpClient(MockEngine { throw Error("Fail to fetch") })).apply { now = { NOW } }
        val e = assertFailsWith<IOException> { c.list(x, x.key.key, ListOptions(waitSeconds = 25)) }
        assertTrue(e is Exception && e.message == "Fail to fetch")
        assertFailsWith<IOException> { c.info() }
        assertFailsWith<IOException> { c.stream(x, 1000) {} }
    }

    @Test
    fun rawJavaScriptErrorIsAnIOException() = runTest {
        val x = Credentials(testKey("x"))
        val c = AndpClient.forUrl("https://relay.example.net", HttpClient(MockEngine { throw js("new TypeError('network error')").unsafeCast<Throwable>() }))
        assertFailsWith<IOException> { c.info() }
    }
}
