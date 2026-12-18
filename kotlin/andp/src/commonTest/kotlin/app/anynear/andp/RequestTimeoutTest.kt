package app.anynear.andp

import app.anynear.andp.AndpClient.Companion.andpDefaults
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.plugins.HttpTimeoutConfig
import io.ktor.client.request.HttpRequestData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Every request carries a time limit for the whole call: the only one the browser engine (fetch) honours, so a long
 * poll that hangs after sleep or a change of network ends there too.
 */
class RequestTimeoutTest {
    /** The time limit of the whole request, in seconds, as the engine sees it. */
    private fun HttpRequestData.requestSeconds(): Long? = getCapabilityOrNull(HttpTimeoutCapability)?.requestTimeoutMillis?.div(1000)

    @Test
    fun everyRequestHasATimeLimit() = runTest {
        val x = Credentials(testKey("x"))
        val seen = mutableMapOf<String, Long?>()
        val http = HttpClient(MockEngine { r ->
            seen[r.method.value + " " + r.url.encodedPath + (r.url.parameters["wait"]?.let { "?wait=$it" } ?: "")] = r.requestSeconds()
            respond("{}", HttpStatusCode.NotFound, headersOf(HttpHeaders.ContentType, "application/json"))
        }) { andpDefaults() }
        val c = AndpClient.forUrl("https://relay.example.net", http).apply { now = { NOW } }
        val space = x.key.key
        val data = ByteArray(8 * 1024)
        val meta = Meta.signData(x.key, space, data, NOW, NOW + 3600, Placement.OBJECT, emptyList(), grant = null)

        assertFailsWith<AndpHttpException> { c.info() }
        assertFailsWith<AndpHttpException> { c.list(x, space) }
        assertFailsWith<AndpHttpException> { c.list(x, space, ListOptions(waitSeconds = 25)) }
        assertFailsWith<AndpHttpException> { c.put(x, meta, data) }
        assertFailsWith<AndpHttpException> { c.get(x, space, meta.id, GetOptions(size = 40 * 1024)) }
        assertFailsWith<AndpHttpException> { c.delete(x, space, meta.id) }
        assertFailsWith<AndpHttpException> { c.status(x, space, listOf(meta.id)) }

        val base = AndpClient.REQUEST_TIMEOUT_SECONDS.toLong()
        assertEquals(base, seen["GET " + AndpPaths.INFO])
        assertEquals(base, seen["GET " + AndpPaths.space(space)])
        // A long poll: its wait plus the usual limit.
        assertEquals(base + 25, seen["GET " + AndpPaths.space(space) + "?wait=25"])
        // An object: the time its bytes take on the slowest connection on top.
        assertEquals(base + 2, seen["PUT " + AndpPaths.obj(space, meta.id)])
        assertEquals(base + 10, seen["GET " + AndpPaths.obj(space, meta.id)])
        assertEquals(base, seen["DELETE " + AndpPaths.obj(space, meta.id)])
        assertEquals(base, seen["POST " + AndpPaths.status(space)])
    }

    @Test
    fun objectOfUnknownSizeGetsTheTimeOfTheLargest() = runTest {
        val x = Credentials(testKey("x"))
        var seen: Long? = null
        val http = HttpClient(MockEngine { r ->
            seen = r.requestSeconds()
            respond("{}", HttpStatusCode.NotFound)
        }) { andpDefaults() }
        val c = AndpClient.forUrl("https://relay.example.net", http).apply { now = { NOW }; maxObjectBytes = 1L shl 20 }
        assertFailsWith<AndpHttpException> { c.get(null, x.key.key, ID.of(byteArrayOf(1))) }
        assertEquals(AndpClient.requestTimeoutSeconds(transferBytes = 1L shl 20), seen)
        // A size above the limit does not stretch it.
        assertFailsWith<AndpHttpException> { c.get(null, x.key.key, ID.of(byteArrayOf(1)), GetOptions(size = 1L shl 40)) }
        assertEquals(AndpClient.requestTimeoutSeconds(transferBytes = 1L shl 20), seen)
    }

    @Test
    fun streamHasNoLimitForTheWholeRequest() = runTest {
        val x = Credentials(testKey("x"))
        var seen: HttpTimeoutConfig? = null
        val http = HttpClient(MockEngine { r ->
            seen = r.getCapabilityOrNull(HttpTimeoutCapability)
            respond("event: ping\ndata: {}\n\n", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "text/event-stream"))
        }) { andpDefaults() }
        val events = mutableListOf<String>()
        AndpClient.forUrl("https://relay.example.net", http).apply { now = { NOW } }.stream(x, 400_000) { events += it.type }
        assertEquals(listOf(Andp.STREAM_EVENT_PING), events)
        assertEquals(HttpTimeoutConfig.INFINITE_TIMEOUT_MS, seen?.requestTimeoutMillis)
        assertEquals(400_000, seen?.socketTimeoutMillis)
    }

    /** A relay that takes the request and never answers: the long poll ends by itself, with an error to catch. */
    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun hangingLongPollFails() = runTest {
        val x = Credentials(testKey("x"))
        val http = HttpClient(MockEngine) {
            engine {
                dispatcher = StandardTestDispatcher(testScheduler)
                addHandler { awaitCancellation() }
            }
            andpDefaults()
        }
        val c = AndpClient.forUrl("https://relay.example.net", http).apply { now = { NOW } }
        val started = currentTime
        assertFailsWith<IOException> { c.list(x, x.key.key, ListOptions(waitSeconds = 25)) }
        assertEquals((AndpClient.REQUEST_TIMEOUT_SECONDS + 25) * 1000L, currentTime - started)
    }
}
