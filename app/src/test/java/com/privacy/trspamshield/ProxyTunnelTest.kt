package com.privacy.trspamshield

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyTunnelTest {

    @Test
    fun hostAndPortValidation_acceptsValidEndpointsAndRejectsInjection() {
        assertTrue(ProxyTunnel.isValidProxyHost("127.0.0.1"))
        assertTrue(ProxyTunnel.isValidProxyHost("::1"))
        assertTrue(ProxyTunnel.isValidProxyHost("localhost"))
        assertTrue(ProxyTunnel.isValidProxyHost("proxy.local.lan"))
        assertTrue(ProxyTunnel.isValidProxyPort(9050))
        assertTrue(ProxyTunnel.isValidProxyPort(1080))

        assertFalse(ProxyTunnel.isValidProxyHost(""))
        assertFalse(ProxyTunnel.isValidProxyHost("   "))
        assertFalse(ProxyTunnel.isValidProxyHost("999.999.999.999"))
        assertFalse(ProxyTunnel.isValidProxyHost("http://127.0.0.1"))
        assertFalse(ProxyTunnel.isValidProxyHost("user@127.0.0.1"))
        assertFalse(ProxyTunnel.isValidProxyHost("127.0.0.1\r\nInjected: 1"))
        assertFalse(ProxyTunnel.isValidProxyPort(0))
        assertFalse(ProxyTunnel.isValidProxyPort(70000))
    }

    @Test
    fun legacyDirectAndHttpProxyKeys_mapSafelyToOrbotSocks5() {
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, FilterSettings().onlineProxyMode)
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, OnlineProxyMode.fromStorageKey("direct"))
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, OnlineProxyMode.fromStorageKey("orbot_http"))
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, OnlineProxyMode.fromStorageKey("custom_http"))
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, OnlineProxyMode.fromStorageKey("unknown"))
        assertEquals(OnlineProxyMode.CUSTOM_SOCKS5, OnlineProxyMode.fromStorageKey("custom_socks5"))

        val orbotEndpoint = ProxyTunnel.resolveEndpoint(FilterSettings())
        assertNotNull(orbotEndpoint)
        assertEquals("127.0.0.1", orbotEndpoint?.host)
        assertEquals(9050, orbotEndpoint?.port)
        assertTrue(orbotEndpoint!!.mode.requiresIsolationAuth)

        val invalidCustom = ProxyTunnel.resolveEndpoint(
            FilterSettings(
                onlineProxyMode = OnlineProxyMode.CUSTOM_SOCKS5,
                customProxyHost = "bad host",
                customProxyPort = 9050
            )
        )
        assertNull(invalidCustom)
    }

    @Test
    fun orbotMode_mustRejectSocksNoAuthAndFailClosed() {
        val executor = Executors.newSingleThreadExecutor()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val serverFuture = executor.submit {
                server.accept().use { conn ->
                    val inp = conn.getInputStream()
                    val out = conn.getOutputStream()
                    val greeting = ByteArray(3)
                    inp.read(greeting)
                    // Orbot modu YALNIZCA RFC 1929 (0x02) sunmalıdır
                    assertArrayEquals(byteArrayOf(0x05, 0x01, 0x02), greeting)
                    // Sahte/yanlış yapılandırılmış sunucu 0x00 (NO AUTH) döndürürse reddedilmelidir
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()
                }
            }

            val attempt = runCatching {
                Socket("127.0.0.1", server.localPort).use { client ->
                    client.soTimeout = 2_000
                    ProxyTunnel.performSocks5hHandshake(
                        socket = client,
                        targetHost = "www.nosorgulama.com",
                        targetPort = 443,
                        requireIsolationAuth = true
                    )
                }
            }

            serverFuture.get(2, TimeUnit.SECONDS)
            assertTrue("Orbot modunda 0x00 NO AUTH reddedilmelidir", attempt.isFailure)
            assertTrue(attempt.exceptionOrNull() is IOException)
        }
        executor.shutdownNow()
    }

    @Test
    fun orbotMode_sendsTorS0X0AndFreshRandomIsolationTokensAndAtyp03() {
        val executor = Executors.newSingleThreadExecutor()
        val capturedPasswords = ArrayList<String>()

        repeat(2) {
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
                val capturedDomain = StringBuilder()
                val capturedUser = StringBuilder()
                val capturedPort = IntArray(1)
                val capturedAtyp = IntArray(1)

                val serverFuture = executor.submit {
                    server.accept().use { conn ->
                        val inp = conn.getInputStream()
                        val out = conn.getOutputStream()

                        val greeting = ByteArray(3)
                        inp.read(greeting)
                        assertArrayEquals(byteArrayOf(0x05, 0x01, 0x02), greeting)
                        out.write(byteArrayOf(0x05, 0x02))
                        out.flush()

                        val authVer = inp.read()
                        assertEquals(0x01, authVer)
                        val userLen = inp.read()
                        val userBytes = ByteArray(userLen)
                        inp.read(userBytes)
                        capturedUser.append(String(userBytes, Charsets.US_ASCII))

                        val passLen = inp.read()
                        assertEquals(32, passLen)
                        val passBytes = ByteArray(passLen)
                        inp.read(passBytes)
                        capturedPasswords.add(String(passBytes, Charsets.US_ASCII))

                        out.write(byteArrayOf(0x01, 0x00))
                        out.flush()

                        val header = ByteArray(4)
                        inp.read(header)
                        assertEquals(0x05, header[0].toInt() and 0xFF)
                        assertEquals(0x01, header[1].toInt() and 0xFF)
                        capturedAtyp[0] = header[3].toInt() and 0xFF

                        val domainLen = inp.read()
                        val domainBytes = ByteArray(domainLen)
                        inp.read(domainBytes)
                        capturedDomain.append(String(domainBytes, Charsets.US_ASCII))

                        val portHi = inp.read()
                        val portLo = inp.read()
                        capturedPort[0] = (portHi shl 8) or portLo

                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                        out.flush()
                    }
                }

                Socket("127.0.0.1", server.localPort).use { client ->
                    client.soTimeout = 2_000
                    ProxyTunnel.performSocks5hHandshake(
                        socket = client,
                        targetHost = "www.nosorgulama.com",
                        targetPort = 443,
                        requireIsolationAuth = true
                    )
                }

                serverFuture.get(2, TimeUnit.SECONDS)
                assertEquals(ProxyTunnel.TOR_ISOLATION_USERNAME, capturedUser.toString())
                assertEquals(0x03, capturedAtyp[0])
                assertEquals("www.nosorgulama.com", capturedDomain.toString())
                assertEquals(443, capturedPort[0])
            }
        }

        executor.shutdownNow()
        assertEquals(2, capturedPasswords.size)
        assertNotEquals("Her sorgu taze ve farklı izolasyon belirteci kullanmalıdır", capturedPasswords[0], capturedPasswords[1])
    }

    @Test
    fun customSocks5Mode_acceptsNoAuthForCompatibility() {
        val executor = Executors.newSingleThreadExecutor()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val serverFuture = executor.submit {
                server.accept().use { conn ->
                    val inp = conn.getInputStream()
                    val out = conn.getOutputStream()

                    val greeting = ByteArray(4)
                    inp.read(greeting)
                    assertArrayEquals(byteArrayOf(0x05, 0x02, 0x02, 0x00), greeting)
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()

                    val header = ByteArray(4)
                    inp.read(header)
                    assertEquals(0x03, header[3].toInt() and 0xFF)
                    val len = inp.read()
                    inp.read(ByteArray(len + 2))

                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                    out.flush()
                }
            }

            Socket("127.0.0.1", server.localPort).use { client ->
                client.soTimeout = 2_000
                ProxyTunnel.performSocks5hHandshake(
                    socket = client,
                    targetHost = "www.kimintelefonu.com",
                    targetPort = 443,
                    requireIsolationAuth = false
                )
            }
            serverFuture.get(2, TimeUnit.SECONDS)
        }
        executor.shutdownNow()
    }

    @Test
    fun canonicalHttpRequest_enforcesMinimalHeadersAndForbidsFingerprintsOrCookies() {
        val headers = ProxyTunnel.buildCanonicalRequestHeaders("www.nosorgulama.com")
        val headerNames = headers.map { it.first.lowercase() }.toSet()

        assertEquals(setOf("host", "user-agent", "accept", "accept-encoding", "connection"), headerNames)
        assertFalse("cookie" in headerNames)
        assertFalse("set-cookie" in headerNames)
        assertFalse("referer" in headerNames)
        assertFalse("origin" in headerNames)
        assertFalse("accept-language" in headerNames)

        val request = ProxyTunnel.formatHttp11GetRequest("/tel/08507711672", "www.nosorgulama.com")
        assertFalse(request.contains("TRSpamShield", ignoreCase = true))
        assertFalse(request.contains("Chrome", ignoreCase = true))
        assertFalse(request.contains("Android", ignoreCase = true))
        assertTrue(request.contains("User-Agent: Mozilla/5.0 (compatible)\r\n"))
        assertTrue(request.contains("Connection: close\r\n"))

        // CRLF enjeksiyonu reddedilmelidir
        val injected = runCatching {
            ProxyTunnel.formatHttp11GetRequest("/tel/0850\r\nCookie: sid=1", "www.nosorgulama.com")
        }
        assertTrue(injected.isFailure)
    }

    @Test
    fun readHttpResponse_decodesChunkedGzipIgnoresSetCookieAndDoesNotFollowRedirects() {
        val rawHtml = "<html><title>08507711672 UYARI!</title><body>Tehlikeli Numara</body></html>"
        val gzBytes = ByteArrayOutputStream().apply {
            GZIPOutputStream(this).use { it.write(rawHtml.toByteArray(Charsets.UTF_8)) }
        }.toByteArray()

        val chunkedPayload = ByteArrayOutputStream().apply {
            val part1 = gzBytes.copyOfRange(0, gzBytes.size / 2)
            val part2 = gzBytes.copyOfRange(gzBytes.size / 2, gzBytes.size)
            write("${part1.size.toString(16)}\r\n".toByteArray(Charsets.US_ASCII))
            write(part1)
            write("\r\n${part2.size.toString(16)}\r\n".toByteArray(Charsets.US_ASCII))
            write(part2)
            write("\r\n0\r\n\r\n".toByteArray(Charsets.US_ASCII))
        }.toByteArray()

        val httpWire = ByteArrayOutputStream().apply {
            write(
                (
                    "HTTP/1.1 200 OK\r\n" +
                        "Content-Type: text/html; charset=utf-8\r\n" +
                        "Set-Cookie: tracking=abc123; Path=/\r\n" +
                        "Content-Encoding: gzip\r\n" +
                        "Transfer-Encoding: chunked\r\n\r\n"
                    ).toByteArray(Charsets.US_ASCII)
            )
            write(chunkedPayload)
        }.toByteArray()

        val parsed = ProxyTunnel.readHttpResponse(
            inputStream = ByteArrayInputStream(httpWire),
            maxCompressedBytes = 64 * 1024,
            maxResponseBytes = 64 * 1024
        )
        assertEquals(200, parsed.statusCode)
        assertEquals(rawHtml, parsed.body)

        // 308 yönlendirmesinde gövde okunmadan Location döndürülmelidir (yönlendirme takip edilmez)
        val redirectWire = (
            "HTTP/1.1 308 Permanent Redirect\r\n" +
                "Location: https://evil.example/leak\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        val redirect = ProxyTunnel.readHttpResponse(
            inputStream = ByteArrayInputStream(redirectWire),
            maxCompressedBytes = 64 * 1024,
            maxResponseBytes = 64 * 1024
        )
        assertEquals(308, redirect.statusCode)
        assertEquals("https://evil.example/leak", redirect.locationHeader)
        assertEquals("", redirect.body)
    }

    @Test
    fun orbotFailure_cannotInvokeDirectNetworking() {
        val closedPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

        val unreachableSettings = FilterSettings(
            onlineLookupEnabled = true,
            useNoSorgulama = true,
            useKiminTelefonu = false,
            useSikayetvar = false,
            onlineProxyMode = OnlineProxyMode.CUSTOM_SOCKS5,
            customProxyHost = "127.0.0.1",
            customProxyPort = closedPort
        )
        val res = OnlineSpamLookup.lookup(
            rawNumber = "02129950645",
            settings = unreachableSettings,
            totalTimeoutMs = 1_500L
        )
        assertFalse(res.isSpam)
        assertFalse(res.hasConclusiveSource)
        assertTrue(res.reason.contains("Doğrudan Bağlantı Yok"))

        val invalidHostSettings = unreachableSettings.copy(customProxyHost = "invalid host")
        val invalidRes = OnlineSpamLookup.lookup(
            rawNumber = "02129950645",
            settings = invalidHostSettings,
            totalTimeoutMs = 1_500L
        )
        assertFalse(invalidRes.isSpam)
        assertFalse(invalidRes.hasConclusiveSource)
        assertTrue(invalidRes.reason.contains("Doğrudan Bağlantı Yok"))
    }
}
