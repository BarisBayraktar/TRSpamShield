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
        assertTrue(ProxyTunnel.isValidProxyPort(8118))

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
    fun resolveEndpoint_mapsModesCorrectly() {
        assertNull(ProxyTunnel.resolveEndpoint(FilterSettings(onlineProxyMode = OnlineProxyMode.DIRECT)))

        val orbotSocks = ProxyTunnel.resolveEndpoint(FilterSettings(onlineProxyMode = OnlineProxyMode.ORBOT_SOCKS5))
        assertNotNull(orbotSocks)
        assertEquals("127.0.0.1", orbotSocks?.host)
        assertEquals(9050, orbotSocks?.port)

        val orbotHttp = ProxyTunnel.resolveEndpoint(FilterSettings(onlineProxyMode = OnlineProxyMode.ORBOT_HTTP))
        assertNotNull(orbotHttp)
        assertEquals("127.0.0.1", orbotHttp?.host)
        assertEquals(8118, orbotHttp?.port)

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
    fun socks5hHandshake_usesAtyp03DomainNameForZeroLocalDnsLeak() {
        val executor = Executors.newSingleThreadExecutor()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val capturedDomain = StringBuilder()
            val capturedPort = IntArray(1)
            val capturedAtyp = IntArray(1)

            val serverFuture = executor.submit {
                server.accept().use { conn ->
                    val inp = conn.getInputStream()
                    val out = conn.getOutputStream()

                    val greeting = ByteArray(4)
                    inp.read(greeting)
                    // RFC 1929 (0x02 Tor stream isolation) + No-Auth (0x00) sunulmalıdır
                    assertArrayEquals(byteArrayOf(0x05, 0x02, 0x02, 0x00), greeting)
                    // Sunucu 0x02 seçtiğinde geçici rastgele kimlik gönderilmelidir
                    out.write(byteArrayOf(0x05, 0x02))
                    out.flush()

                    val authVer = inp.read()
                    assertEquals(0x01, authVer)
                    val userLen = inp.read()
                    assertTrue(userLen >= 8)
                    val userBytes = ByteArray(userLen)
                    inp.read(userBytes)
                    val passLen = inp.read()
                    assertTrue(passLen >= 8)
                    val passBytes = ByteArray(passLen)
                    inp.read(passBytes)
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

                    // RFC 1928 success reply (IPv4 127.0.0.1:0)
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                    out.flush()
                }
            }

            Socket("127.0.0.1", server.localPort).use { client ->
                client.soTimeout = 2_000
                ProxyTunnel.performSocks5hHandshake(client, "www.nosorgulama.com", 443)
            }

            serverFuture.get(2, TimeUnit.SECONDS)
            assertEquals(0x03, capturedAtyp[0])
            assertEquals("www.nosorgulama.com", capturedDomain.toString())
            assertEquals(443, capturedPort[0])
        }
        executor.shutdownNow()
    }

    @Test
    fun httpConnectHandshake_sendsConnectRequestAndRejectsErrorStatus() {
        val executor = Executors.newSingleThreadExecutor()
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val capturedLine = StringBuilder()
            val serverFuture = executor.submit {
                server.accept().use { conn ->
                    val reader = conn.getInputStream().bufferedReader(Charsets.US_ASCII)
                    capturedLine.append(reader.readLine().orEmpty())
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    conn.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    conn.getOutputStream().flush()
                }
            }

            Socket("127.0.0.1", server.localPort).use { client ->
                client.soTimeout = 2_000
                ProxyTunnel.performHttpConnectHandshake(client, "www.sikayetvar.com", 443)
            }

            serverFuture.get(2, TimeUnit.SECONDS)
            assertEquals("CONNECT www.sikayetvar.com:443 HTTP/1.1", capturedLine.toString())
        }

        // HTTP 407 yanıtı hata fırlatmalıdır
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val serverFuture = executor.submit {
                server.accept().use { conn ->
                    val reader = conn.getInputStream().bufferedReader(Charsets.US_ASCII)
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    conn.getOutputStream().write("HTTP/1.1 407 Proxy Auth Required\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    conn.getOutputStream().flush()
                }
            }

            val failed = runCatching {
                Socket("127.0.0.1", server.localPort).use { client ->
                    client.soTimeout = 2_000
                    ProxyTunnel.performHttpConnectHandshake(client, "www.sikayetvar.com", 443)
                }
            }
            serverFuture.get(2, TimeUnit.SECONDS)
            assertTrue(failed.isFailure)
            assertTrue(failed.exceptionOrNull() is IOException)
        }
        executor.shutdownNow()
    }

    @Test
    fun readHttpResponse_decodesChunkedGzipAndHonorsRedirects() {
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

        // 308 yönlendirmesinde gövde okunmadan Location döndürülmelidir
        val redirectWire = (
            "HTTP/1.1 308 Permanent Redirect\r\n" +
                "Location: /sikayetler?k=03120000001\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        val redirect = ProxyTunnel.readHttpResponse(
            inputStream = ByteArrayInputStream(redirectWire),
            maxCompressedBytes = 64 * 1024,
            maxResponseBytes = 64 * 1024
        )
        assertEquals(308, redirect.statusCode)
        assertEquals("/sikayetler?k=03120000001", redirect.locationHeader)
        assertEquals("", redirect.body)
    }

    @Test
    fun lookup_failsClosedWithoutDirectFallbackWhenProxyUnreachableOrInvalid() {
        // Kullanılmayan kapalı bir yerel port bul
        val closedPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

        val unreachableProxySettings = FilterSettings(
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
            settings = unreachableProxySettings,
            totalTimeoutMs = 1_500L
        )
        assertFalse(res.isSpam)
        assertFalse(res.hasConclusiveSource)
        assertTrue("Proxy erişilemediğinde IP korundu mesajı bekleniyordu: ${res.reason}", res.reason.contains("IP Korundu"))

        // Geçersiz proxy host ayarı doğrudan bağlantıya düşmeden reddedilmelidir
        val invalidHostSettings = unreachableProxySettings.copy(customProxyHost = "invalid host")
        val invalidRes = OnlineSpamLookup.lookup(
            rawNumber = "02129950645",
            settings = invalidHostSettings,
            totalTimeoutMs = 1_500L
        )
        assertFalse(invalidRes.isSpam)
        assertFalse(invalidRes.hasConclusiveSource)
        assertTrue(invalidRes.reason.contains("Doğrudan Bağlantı Engellendi"))
    }

    @Test
    fun defaultsAndHeaders_protectIpAndHideAppFingerprint() {
        // Varsayılan proxy modu fail-closed Orbot/Tor olmalıdır (yanlışlıkla gerçek IP sızmamalı)
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, FilterSettings().onlineProxyMode)
        assertEquals(OnlineProxyMode.ORBOT_SOCKS5, OnlineProxyMode.fromStorageKey("unknown_value"))

        // User-Agent uygulama adını veya sürümünü üçüncü partilere sızdırmamalıdır
        assertFalse(OnlineSpamLookup.USER_AGENT.contains("TRSpamShield", ignoreCase = true))
    }
}
