package com.privacy.trspamshield

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import java.util.Locale
import java.util.zip.GZIPInputStream
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class OnlineProxyMode(val storageKey: String, val displayName: String) {
    ORBOT_SOCKS5("orbot_socks5", "Orbot / Tor (SOCKS5h :9050)"),
    CUSTOM_SOCKS5("custom_socks5", "Özel SOCKS5h Proxy (Gelişmiş)");

    val requiresIsolationAuth: Boolean
        get() = this == ORBOT_SOCKS5

    companion object {
        fun fromStorageKey(key: String?): OnlineProxyMode {
            // Eski direct / http proxy değerleri dahil bilinmeyen tüm değerler güvenle Orbot SOCKS5h'ye döner
            return values().firstOrNull { it.storageKey == key } ?: ORBOT_SOCKS5
        }
    }
}

data class ProxyEndpoint(
    val mode: OnlineProxyMode,
    val host: String,
    val port: Int
)

/**
 * Sıfır bağımlılıklı, yalnızca SOCKS5h (RFC 1928 ATYP=0x03) üzerinden çalışan
 * DNS sızıntısız TLS tünel istemcisi.
 *
 * - Doğrudan (proxy'siz) internet bağlantısı yolu bulunmaz; tüm otomatik çevrimiçi sorgular
 *   yalnızca SOCKS5h tüneli üzerinden gider (fail-closed).
 * - Hedef alan adı yerel DNS'e sorulmaz; doğrudan SOCKS5h ATYP=0x03 ile proxy'ye iletilir.
 * - `ORBOT_SOCKS5` modunda RFC 1929 kullanıcı adı/parola izolasyonu (`<torS0X>0` + taze
 *   rastgele 128-bit belirteç) ZORUNLUDUR; sunucu `0x00` (NO AUTH) dönerse bağlantı reddedilir.
 * - Her sorgu sonrası TLS oturumu yeniden kullanımı önlemek için geçersiz kılınır.
 */
object ProxyTunnel {
    const val ORBOT_HOST = "127.0.0.1"
    const val ORBOT_SOCKS5_PORT = 9050
    const val MAX_PROXY_HOST_LENGTH = 253

    // Tor SOCKS uzantıları belirtimi: izolasyon parametresi için standart ön ek
    internal const val TOR_ISOLATION_USERNAME = "<torS0X>0"

    // Uygulama adı, sürüm, cihaz modeli veya sahte tarayıcı kimliği içermeyen minimal User-Agent
    internal const val CANONICAL_USER_AGENT = "Mozilla/5.0 (compatible)"

    private const val MAX_HEADER_BYTES = 16 * 1024
    private const val MAX_HEADER_LINES = 64
    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val secureRandom = SecureRandom()

    private val IPV4_REGEX = Regex(
        "^(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    )
    private val IPV6_REGEX = Regex("^[0-9a-fA-F:]{2,39}$")
    private val HOSTNAME_REGEX = Regex(
        "^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
    )

    private val FORBIDDEN_REQUEST_HEADERS = setOf(
        "cookie",
        "set-cookie",
        "referer",
        "origin",
        "accept-language",
        "dnt",
        "x-requested-with",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform"
    )

    fun isValidProxyHost(host: String): Boolean {
        val trimmed = host.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_PROXY_HOST_LENGTH) return false
        if (trimmed.any { it.isWhitespace() || it.code < 0x20 || it == '/' || it == '@' || it == '\\' }) {
            return false
        }
        if (trimmed.all { it in '0'..'9' || it == '.' }) {
            return IPV4_REGEX.matches(trimmed)
        }
        return (trimmed.contains(':') && IPV6_REGEX.matches(trimmed)) ||
            HOSTNAME_REGEX.matches(trimmed)
    }

    fun isValidProxyPort(port: Int): Boolean = port in 1..65535

    fun resolveEndpoint(settings: FilterSettings): ProxyEndpoint? {
        return when (settings.onlineProxyMode) {
            OnlineProxyMode.ORBOT_SOCKS5 -> ProxyEndpoint(
                mode = OnlineProxyMode.ORBOT_SOCKS5,
                host = ORBOT_HOST,
                port = ORBOT_SOCKS5_PORT
            )
            OnlineProxyMode.CUSTOM_SOCKS5 -> {
                val host = settings.customProxyHost.trim()
                val port = settings.customProxyPort
                if (!isValidProxyHost(host) || !isValidProxyPort(port)) {
                    null
                } else {
                    ProxyEndpoint(OnlineProxyMode.CUSTOM_SOCKS5, host, port)
                }
            }
        }
    }

    /**
     * Yapılandırılan SOCKS5h proxy'ye ulaşılıp ulaşılamadığını ve Orbot modunda RFC 1929
     * izolasyon kimlik doğrulamasının kabul edildiğini telefon numarası göndermeden test eder.
     */
    fun testProxyReachability(
        endpoint: ProxyEndpoint,
        timeoutMs: Int = 1_500
    ): Result<String> {
        return runCatching {
            require(isValidProxyHost(endpoint.host)) { "Geçersiz proxy adresi" }
            require(isValidProxyPort(endpoint.port)) { "Geçersiz proxy portu" }
            Socket().use { socket ->
                socket.connect(InetSocketAddress(endpoint.host, endpoint.port), timeoutMs)
                socket.soTimeout = timeoutMs
                negotiateSocks5Auth(
                    inp = socket.getInputStream(),
                    out = socket.getOutputStream(),
                    requireIsolationAuth = endpoint.mode.requiresIsolationAuth
                )
                if (endpoint.mode.requiresIsolationAuth) {
                    "Orbot / Tor SOCKS5h hazır — RFC 1929 izolasyonu doğrulandı (${endpoint.host}:${endpoint.port})"
                } else {
                    "Özel SOCKS5h proxy hazır (${endpoint.host}:${endpoint.port})"
                }
            }
        }
    }

    internal fun buildCanonicalRequestHeaders(targetHost: String): List<Pair<String, String>> {
        val headers = listOf(
            "Host" to targetHost,
            "User-Agent" to CANONICAL_USER_AGENT,
            "Accept" to "text/html",
            "Accept-Encoding" to "gzip",
            "Connection" to "close"
        )
        require(headers.none { it.first.lowercase(Locale.ROOT) in FORBIDDEN_REQUEST_HEADERS }) {
            "Yasaklı HTTP isteği başlığı tespit edildi"
        }
        return headers
    }

    internal fun formatHttp11GetRequest(pathAndQuery: String, targetHost: String): String {
        require(!pathAndQuery.any { it == '\r' || it == '\n' || it.code < 0x20 }) {
            "Geçersiz istek yolu"
        }
        require(!targetHost.any { it == '\r' || it == '\n' || it.code < 0x20 }) {
            "Geçersiz hedef alan adı"
        }
        val headers = buildCanonicalRequestHeaders(targetHost)
        return buildString {
            append("GET ").append(pathAndQuery).append(" HTTP/1.1\r\n")
            for ((name, value) in headers) {
                append(name).append(": ").append(value).append("\r\n")
            }
            append("\r\n")
        }
    }

    fun httpsGetViaSocks5h(
        urlString: String,
        endpoint: ProxyEndpoint,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        maxCompressedBytes: Int,
        maxResponseBytes: Int,
        sslSocketFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
    ): HttpResponseData {
        require(OnlineSpamLookup.isAllowedHttpUrl(urlString)) { "İzin verilmeyen sorgu adresi" }
        require(isValidProxyHost(endpoint.host)) { "Geçersiz proxy adresi" }
        require(isValidProxyPort(endpoint.port)) { "Geçersiz proxy portu" }
        require(connectTimeoutMs > 0 && readTimeoutMs > 0) { "Geçersiz zaman aşımı" }

        val uri = URI(urlString)
        val targetHost = uri.host?.lowercase(Locale.ROOT)
            ?: throw IllegalArgumentException("Geçersiz hedef alan adı")
        val targetPort = 443
        val rawPath = uri.rawPath.orEmpty().ifEmpty { "/" }
        val rawQuery = uri.rawQuery
        val pathAndQuery = if (rawQuery.isNullOrEmpty()) rawPath else "$rawPath?$rawQuery"
        val requestText = formatHttp11GetRequest(pathAndQuery, targetHost)

        val rawSocket = Socket()
        var sslSocket: SSLSocket? = null

        return try {
            // Yalnızca yerel/yapılandırılmış proxy adresine bağlan; hedef alan adı yerel DNS'e ASLA sorulmaz
            rawSocket.connect(InetSocketAddress(endpoint.host, endpoint.port), connectTimeoutMs)
            rawSocket.soTimeout = readTimeoutMs

            performSocks5hHandshake(
                socket = rawSocket,
                targetHost = targetHost,
                targetPort = targetPort,
                requireIsolationAuth = endpoint.mode.requiresIsolationAuth
            )

            // Tünel üzerinden TLS başlat ve SNI + sistem CA + HostnameVerifier ile doğrula
            val upgraded = sslSocketFactory.createSocket(rawSocket, targetHost, targetPort, true) as SSLSocket
            sslSocket = upgraded
            upgraded.soTimeout = readTimeoutMs
            val params = upgraded.sslParameters
            params.serverNames = listOf(SNIHostName(targetHost))
            params.endpointIdentificationAlgorithm = "HTTPS"
            upgraded.sslParameters = params
            upgraded.startHandshake()

            val hostnameVerified = HttpsURLConnection.getDefaultHostnameVerifier()
                .verify(targetHost, upgraded.session)
            if (!hostnameVerified) {
                throw SSLPeerUnverifiedException("TLS sertifika ana bilgisayar adı doğrulanamadı: $targetHost")
            }
            // TLS oturumunun yeniden kullanılmasını önlemek için oturumu geçersiz kıl
            runCatching { upgraded.session.invalidate() }

            val out = upgraded.outputStream
            out.write(requestText.toByteArray(Charsets.US_ASCII))
            out.flush()

            readHttpResponse(
                inputStream = BufferedInputStream(upgraded.inputStream, 8192),
                maxCompressedBytes = maxCompressedBytes,
                maxResponseBytes = maxResponseBytes
            )
        } finally {
            runCatching { sslSocket?.session?.invalidate() }
            runCatching { sslSocket?.close() }
            runCatching { rawSocket.close() }
        }
    }

    internal fun performSocks5hHandshake(
        socket: Socket,
        targetHost: String,
        targetPort: Int,
        requireIsolationAuth: Boolean = true
    ) {
        val hostBytes = targetHost.toByteArray(Charsets.US_ASCII)
        require(hostBytes.size in 1..255) { "Geçersiz hedef alan adı uzunluğu" }
        val out = socket.getOutputStream()
        val inp = socket.getInputStream()

        // 1. RFC 1929 Tor akış/devre izolasyonu (ORBOT_SOCKS5 modunda ZORUNLU, NO AUTH kabul edilmez)
        negotiateSocks5Auth(inp, out, requireIsolationAuth)

        // 2. CONNECT isteği: ATYP=0x03 (DOMAINNAME -> hedef DNS yalnızca proxy/Tor tarafından çözülür)
        val req = ByteArray(4 + 1 + hostBytes.size + 2)
        req[0] = 0x05
        req[1] = 0x01 // CONNECT
        req[2] = 0x00 // RSV
        req[3] = 0x03 // ATYP = DOMAINNAME (yerel DNS sızıntısı yok)
        req[4] = hostBytes.size.toByte()
        System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
        req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
        req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
        out.write(req)
        out.flush()

        // 3. Yanıt: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
        val replyHeader = ByteArray(4)
        readFully(inp, replyHeader)
        if (replyHeader[0] != 0x05.toByte() || replyHeader[1] != 0x00.toByte()) {
            throw IOException("SOCKS5h bağlantı hatası: kod=${replyHeader[1].toInt() and 0xFF}")
        }
        when (replyHeader[3].toInt() and 0xFF) {
            0x01 -> readFully(inp, ByteArray(4 + 2))
            0x03 -> {
                val len = inp.read()
                if (len < 0) throw EOFException("SOCKS5h yanıtı eksik")
                readFully(inp, ByteArray(len + 2))
            }
            0x04 -> readFully(inp, ByteArray(16 + 2))
            else -> throw IOException("Bilinmeyen SOCKS5 ATYP")
        }
    }

    private fun negotiateSocks5Auth(
        inp: InputStream,
        out: OutputStream,
        requireIsolationAuth: Boolean
    ) {
        if (requireIsolationAuth) {
            // Orbot / Tor modu: YALNIZCA RFC 1929 (0x02) sunulur; 0x00 NO AUTH reddedilir
            out.write(byteArrayOf(0x05, 0x01, 0x02))
        } else {
            // Özel SOCKS5h uyumluluk modu: önce 0x02, desteklenmiyorsa 0x00
            out.write(byteArrayOf(0x05, 0x02, 0x02, 0x00))
        }
        out.flush()

        val methodResp = ByteArray(2)
        readFully(inp, methodResp)
        if (methodResp[0] != 0x05.toByte()) {
            throw IOException("Geçersiz SOCKS5 sürümü")
        }
        val chosenMethod = methodResp[1].toInt() and 0xFF
        if (requireIsolationAuth && chosenMethod != 0x02) {
            throw IOException("Tor SOCKS5 uç noktası RFC 1929 izolasyon kimlik doğrulamasını kabul etmedi")
        }

        when (chosenMethod) {
            0x00 -> return
            0x02 -> {
                val user = TOR_ISOLATION_USERNAME.toByteArray(Charsets.US_ASCII)
                val pass = generateFreshIsolationToken().toByteArray(Charsets.US_ASCII)
                val authReq = ByteArray(3 + user.size + pass.size)
                authReq[0] = 0x01 // RFC 1929 subnegotiation version
                authReq[1] = user.size.toByte()
                System.arraycopy(user, 0, authReq, 2, user.size)
                authReq[2 + user.size] = pass.size.toByte()
                System.arraycopy(pass, 0, authReq, 3 + user.size, pass.size)
                out.write(authReq)
                out.flush()

                val authResp = ByteArray(2)
                readFully(inp, authResp)
                if (authResp[0] != 0x01.toByte() || authResp[1] != 0x00.toByte()) {
                    throw IOException("SOCKS5 RFC 1929 izolasyon kimlik doğrulaması reddedildi")
                }
            }
            else -> throw IOException("SOCKS5 kimlik doğrulama yöntemi desteklenmiyor: $chosenMethod")
        }
    }

    internal fun generateFreshIsolationToken(): String {
        val raw = ByteArray(16) // 128-bit taze rastgele belirteç (numara/zaman/cihazdan bağımsız)
        secureRandom.nextBytes(raw)
        val out = CharArray(raw.size * 2)
        for (i in raw.indices) {
            val v = raw[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }

    internal fun readHttpResponse(
        inputStream: InputStream,
        maxCompressedBytes: Int,
        maxResponseBytes: Int
    ): HttpResponseData {
        val headerBytes = readUntilHeaderEnd(inputStream, MAX_HEADER_BYTES)
        val lines = String(headerBytes, Charsets.ISO_8859_1).split("\r\n")
        val statusLine = lines.firstOrNull().orEmpty()
        val statusCode = parseStatusCode(statusLine)

        val headers = HashMap<String, String>()
        var headerCount = 0
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            headerCount++
            if (headerCount > MAX_HEADER_LINES) {
                throw IOException("Çok fazla HTTP başlığı")
            }
            val colon = line.indexOf(':')
            if (colon > 0) {
                val name = line.substring(0, colon).trim().lowercase(Locale.ROOT)
                // Set-Cookie dahil tüm çerez başlıklarını yok say
                if (name == "set-cookie") continue
                val value = line.substring(colon + 1).trim()
                headers[name] = value
            }
        }

        val location = headers["location"]
        if (statusCode in 300..399) {
            // Yönlendirmeler asla otomatik takip edilmez (host allowlist / Tor kaçışını önler)
            return HttpResponseData(statusCode = statusCode, locationHeader = location, body = "")
        }

        val isChunked = headers["transfer-encoding"]?.lowercase(Locale.ROOT)?.contains("chunked") == true
        val isGzip = headers["content-encoding"]?.lowercase(Locale.ROOT)?.contains("gzip") == true

        val boundedWire: InputStream = LimitedInputStream(inputStream, maxCompressedBytes)
        val payloadStream: InputStream = if (isChunked) {
            ChunkedInputStream(boundedWire, maxCompressedBytes)
        } else {
            boundedWire
        }
        val decodedStream: InputStream = if (isGzip) {
            GZIPInputStream(payloadStream)
        } else {
            payloadStream
        }

        val body = readBoundedUtf8(decodedStream, maxResponseBytes)
        return HttpResponseData(statusCode = statusCode, locationHeader = location, body = body)
    }

    private fun parseStatusCode(statusLine: String): Int {
        val parts = statusLine.trim().split(' ')
        if (parts.size < 2 || !parts[0].startsWith("HTTP/1.", ignoreCase = true)) {
            throw IOException("Geçersiz HTTP durum satırı")
        }
        return parts[1].toIntOrNull() ?: throw IOException("Geçersiz HTTP durum kodu")
    }

    private fun readUntilHeaderEnd(inp: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var state = 0
        while (out.size() < maxBytes) {
            val b = inp.read()
            if (b == -1) throw EOFException("HTTP başlığı tamamlanmadan bağlantı kapandı")
            out.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (state == 4) return out.toByteArray()
        }
        throw IOException("HTTP başlığı boyut sınırını aştı")
    }

    private fun readFully(inp: InputStream, dest: ByteArray) {
        var offset = 0
        while (offset < dest.size) {
            val read = inp.read(dest, offset, dest.size - offset)
            if (read < 0) throw EOFException("Beklenmeyen akış sonu")
            offset += read
        }
    }

    private fun readBoundedUtf8(inputStream: InputStream, maxBytes: Int): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (total < maxBytes) {
            val toRead = minOf(buffer.size, maxBytes - total)
            val read = inputStream.read(buffer, 0, toRead)
            if (read <= 0) break
            output.write(buffer, 0, read)
            total += read
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private class LimitedInputStream(
        input: InputStream,
        private var remaining: Int
    ) : FilterInputStream(input) {
        override fun read(): Int {
            if (remaining <= 0) return -1
            val b = super.read()
            if (b != -1) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val n = super.read(b, off, minOf(len, remaining))
            if (n > 0) remaining -= n
            return n
        }
    }

    internal class ChunkedInputStream(
        private val source: InputStream,
        private var maxTotalBytes: Int
    ) : InputStream() {
        private var chunkRemaining = 0
        private var finished = false

        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n <= 0) -1 else (single[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (finished || maxTotalBytes <= 0) return -1
            if (len == 0) return 0
            while (chunkRemaining == 0) {
                val sizeLine = readLineAscii(source) ?: run {
                    finished = true
                    return -1
                }
                val hex = sizeLine.substringBefore(';').trim()
                if (hex.isEmpty()) continue
                val parsed = hex.toIntOrNull(16) ?: throw IOException("Geçersiz chunk boyutu")
                if (parsed == 0) {
                    finished = true
                    return -1
                }
                chunkRemaining = parsed
            }
            val toRead = minOf(len, chunkRemaining, maxTotalBytes)
            val n = source.read(b, off, toRead)
            if (n < 0) {
                finished = true
                return -1
            }
            chunkRemaining -= n
            maxTotalBytes -= n
            if (chunkRemaining == 0) {
                consumeCrlf(source)
            }
            return n
        }

        private fun readLineAscii(inp: InputStream): String? {
            val sb = StringBuilder(16)
            while (sb.length < 64) {
                val c = inp.read()
                if (c == -1) return if (sb.isEmpty()) null else sb.toString()
                if (c == '\n'.code) break
                if (c != '\r'.code) sb.append(c.toChar())
            }
            return sb.toString()
        }

        private fun consumeCrlf(inp: InputStream) {
            val first = inp.read()
            if (first == '\r'.code) {
                inp.read()
            }
        }
    }
}
