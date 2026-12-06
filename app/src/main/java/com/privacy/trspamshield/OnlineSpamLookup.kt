package com.privacy.trspamshield

import java.net.URI
import java.util.Locale
import java.util.concurrent.TimeUnit

enum class LookupSource(val displayName: String) {
    NOSORGULAMA("NoSorgulama"),
    KIMINTELEFONU("KiminTelefonu"),
    SIKAYETVAR("Şikayetvar"),
    TRUECALLER("Truecaller")
}

enum class LookupOutcome {
    SPAM,
    CLEAN,
    ERROR
}

data class SourceLookupResult(
    val source: LookupSource,
    val outcome: LookupOutcome,
    val detail: String
)

data class OnlineLookupResult(
    val isSpam: Boolean,
    val reason: String,
    val hasConclusiveSource: Boolean,
    val sourceResults: List<SourceLookupResult>,
    val timedOut: Boolean = false
)

data class BrowserLookupLink(
    val source: LookupSource,
    val url: String
)

data class HttpResponseData(
    val statusCode: Int,
    val locationHeader: String?,
    val body: String
)

/**
 * İsteğe bağlı (opt-in) çevrimiçi spam sorgulama motoru.
 *
 * - Yalnızca kullanıcı açıkça etkinleştirdiğinde, `READ_CONTACTS` izni mevcutken ve yerel
 *   kurallar/önbellek eşleşmediğinde çağrılır.
 * - Doğrudan (proxy'siz) ağ bağlantısı yolu içermez; tüm otomatik sorgular yalnızca fail-closed
 *   SOCKS5h tüneli (varsayılan: Orbot / Tor `127.0.0.1:9050`, RFC 1929 zorunlu, remote DNS)
 *   üzerinden gider.
 * - Veri minimizasyonu için etkin sağlayıcılar sabit sırayla (1. NoSorgulama, 2. KiminTelefonu,
 *   3. Şikayetvar) sırayla sorgulanır; spam tespiti yapıldığında sonraki sağlayıcılara numara
 *   gönderilmeden durulur.
 * - Truecaller herkese açık ücretsiz bir sorgu API'si sunmadığından yalnızca tarayıcı kısayolu
 *   (`ACTION_VIEW`) üzerinden desteklenir.
 */
object OnlineSpamLookup {
    const val CALL_TOTAL_TIMEOUT_MS: Long = 3_800L
    const val MANUAL_TEST_TIMEOUT_MS: Long = 6_000L
    const val PROXY_CONNECT_TIMEOUT_MS: Int = 1_200
    const val PROXY_READ_TIMEOUT_MS: Int = 2_400
    const val MAX_RESPONSE_BYTES: Int = 128 * 1024
    const val MAX_COMPRESSED_BYTES: Int = 256 * 1024

    private const val MIN_REMAINING_BUDGET_MS: Long = 150L
    private const val MAX_COMMENTS_SCANNED = 50
    private const val MAX_COMMENT_BLOCK_CHARS = 1_024
    private const val SIKAYETVAR_COMPLAINT_THRESHOLD = 3

    private val ALLOWED_HTTP_HOSTS = setOf(
        "www.nosorgulama.com",
        "www.kimintelefonu.com",
        "www.sikayetvar.com"
    )
    private val ALLOWED_BROWSER_HOSTS = ALLOWED_HTTP_HOSTS + "www.truecaller.com"

    private val HTML_TAG_REGEX = Regex("<[^>]{1,256}>")
    private val WHITESPACE_REGEX = Regex("\\s+")

    // NoSorgulama patterns (strictly bounded, linear time)
    private val NOSORGULAMA_NEGATIVE_BANNER = Regex(
        """(?:id=["']infoTel["'][^>]{0,160}class=["'][^"']{0,160}\bnegative\b|class=["'][^"']{0,160}\bphone-general-info\b[^"']{0,160}\bnegative\b)""",
        RegexOption.IGNORE_CASE
    )
    private val NOSORGULAMA_POSITIVE_BANNER = Regex(
        """(?:id=["']infoTel["'][^>]{0,160}class=["'][^"']{0,160}\bpositive\b|class=["'][^"']{0,160}\bphone-general-info\b[^"']{0,160}\bpositive\b)""",
        RegexOption.IGNORE_CASE
    )
    private val NOSORGULAMA_COUNT_HIDDEN = Regex(
        """(?:id=["']hcountyorum["'][^>]{0,80}value=["'](\d{1,7})["']|value=["'](\d{1,7})["'][^>]{0,80}id=["']hcountyorum["'])""",
        RegexOption.IGNORE_CASE
    )
    private val NOSORGULAMA_COUNT_SPAN = Regex(
        """id=["']countyorum["'][^>]{0,80}>[ \t\r\n]{0,8}(\d{1,7})[ \t\r\n]{0,8}<""",
        RegexOption.IGNORE_CASE
    )
    private val NOSORGULAMA_DANGEROUS_BADGE = Regex(
        """<span[^>]{0,120}class=["'][^"']{0,120}\btehlikeli\b[^"']{0,120}["'][^>]{0,120}>""",
        RegexOption.IGNORE_CASE
    )
    private val NOSORGULAMA_SAFE_BADGE = Regex(
        """<span[^>]{0,120}class=["'][^"']{0,120}\bguvenli\b[^"']{0,120}["'][^>]{0,120}>""",
        RegexOption.IGNORE_CASE
    )
    private val NOSORGULAMA_COMMENT_OPEN = Regex(
        """<p[^>]{0,120}class=["'][^"']{0,120}\bcomment_text\b[^"']{0,120}["'][^>]{0,120}>""",
        RegexOption.IGNORE_CASE
    )

    // KiminTelefonu patterns
    private val KIMINTELEFONU_REVIEW_OPEN = Regex(
        """<div[^>]{0,120}class=["'][^"']{0,120}\breview-post\b[^"']{0,120}["'][^>]{0,120}>""",
        RegexOption.IGNORE_CASE
    )

    // Şikayetvar patterns (bounded whitespace, prevents ReDoS)
    private val SIKAYETVAR_COUNT_HTML = Regex(
        """>[ \t\r\n]{0,16}(\d{1,3}(?:\.\d{3}){0,2}|\d{1,6})[ \t\r\n]{0,8}[Şş]ikayet[ \t\r\n]{0,16}<""",
        RegexOption.IGNORE_CASE
    )
    private val SIKAYETVAR_COUNT_RSC = Regex(
        """\\?"children\\?"[ \t]{0,4}:[ \t]{0,4}\\?"(\d{1,3}(?:\.\d{3}){0,2}|\d{1,6})[ \t]{1,4}[Şş]ikayet\\?"""",
        RegexOption.IGNORE_CASE
    )

    private val ANTI_BOT_MARKERS = listOf(
        "cf-browser-verification",
        "challenge-platform",
        "/cdn-cgi/challenge-platform",
        "just a moment...",
        "attention required! | cloudflare",
        "g-recaptcha",
        "h-captcha",
        "cf-turnstile"
    )

    // Türkçe aksanlı/aksansız normalize edilmiş anahtar kelimeler
    private val SPAM_KEYWORDS = listOf(
        "dolandir",
        "spam",
        "sahte",
        "bahis",
        "kumar",
        "taciz",
        "rahatsiz",
        "acmayin",
        "acma ",
        "acmayiniz",
        "engelle",
        "pazarlama",
        "reklam",
        "anket",
        "cagri merkezi",
        "call center",
        "otomatik arama",
        "robot",
        "tehlikeli",
        "supheli",
        "sahtekar",
        "icra",
        "ceza dosya",
        "uzlastirma",
        "kripto",
        "forex",
        "bonus",
        "yatirim danisman",
        "taahhut",
        "digiturk",
        "internet yenileme",
        "istenmeyen arama"
    )

    private val SAFE_KEYWORDS = listOf(
        "guvenilir",
        "sorun yok",
        "zararsiz",
        "gercek numara",
        "resmi numara",
        "guvenli numara",
        "tesekkur"
    )

    /**
     * Harici tarayıcıda açılacak bağlantının yalnızca izinli HTTPS kaynaklarından biri olduğunu doğrular.
     */
    fun isAllowedBrowserUrl(urlString: String): Boolean {
        return isAllowedHttpsUrl(urlString, ALLOWED_BROWSER_HOSTS)
    }

    internal fun isAllowedHttpUrl(urlString: String): Boolean {
        return isAllowedHttpsUrl(urlString, ALLOWED_HTTP_HOSTS)
    }

    private fun isAllowedHttpsUrl(urlString: String, allowedHosts: Set<String>): Boolean {
        if (urlString.length > 256 || !urlString.startsWith("https://")) return false
        return runCatching {
            val uri = URI(urlString)
            val host = uri.host?.lowercase(Locale.ROOT) ?: return false
            uri.scheme.equals("https", ignoreCase = true) &&
                host in allowedHosts &&
                uri.port == -1 &&
                uri.userInfo == null
        }.getOrDefault(false)
    }

    /**
     * Türkiye çevrimiçi sorgu sitelerine gönderilebilecek standart numara formatı üretir.
     * Kısa kodlar (112, 155, 532 vb.), gizli numaralar ve yurt dışı numaralar için null döner.
     */
    fun formatTrQueryNumber(rawNumber: String?): String? {
        val trimmed = rawNumber?.trim()?.take(64).orEmpty()
        if (trimmed.isEmpty() || TrSpamEngine.isForeignNumber(trimmed)) return null
        val normalized = TrSpamEngine.normalizeTrNumber(trimmed)
        return when {
            normalized.length == 10 && normalized[0] in '2'..'9' -> "0$normalized"
            normalized.length == 7 && normalized.startsWith("444") -> normalized
            else -> null
        }
    }

    /**
     * İnternet sorgusu kapalıyken bile kullanıcı isteğiyle tarayıcıda (`ACTION_VIEW`)
     * açılabilecek arama bağlantılarını üretir.
     */
    fun buildBrowserLookupLinks(rawNumber: String?): List<BrowserLookupLink> {
        val trimmed = rawNumber?.trim()?.take(64).orEmpty()
        if (trimmed.isEmpty()) return emptyList()

        val trQuery = formatTrQueryNumber(trimmed)
        if (trQuery != null) {
            val normalized = TrSpamEngine.normalizeTrNumber(trimmed)
            return listOf(
                BrowserLookupLink(
                    source = LookupSource.NOSORGULAMA,
                    url = "https://www.nosorgulama.com/tel/$trQuery"
                ),
                BrowserLookupLink(
                    source = LookupSource.KIMINTELEFONU,
                    url = "https://www.kimintelefonu.com/arama2.php?tel=$trQuery"
                ),
                BrowserLookupLink(
                    source = LookupSource.SIKAYETVAR,
                    url = "https://www.sikayetvar.com/$trQuery"
                ),
                BrowserLookupLink(
                    source = LookupSource.TRUECALLER,
                    url = "https://www.truecaller.com/search/tr/$normalized"
                )
            )
        }

        // Yurt dışı veya standart dışı ama E.164 uzunluğunda (7..15 rakam) numaralar için yalnızca Truecaller
        val rawDigits = trimmed.replace(Regex("[^0-9]"), "")
        val e164Digits = if (trimmed.startsWith("00") && rawDigits.startsWith("00")) {
            rawDigits.removePrefix("00")
        } else {
            rawDigits
        }
        if (e164Digits.length in 7..15) {
            val region = if (TrSpamEngine.isForeignNumber(trimmed)) "global" else "tr"
            return listOf(
                BrowserLookupLink(
                    source = LookupSource.TRUECALLER,
                    url = "https://www.truecaller.com/search/$region/$e164Digits"
                )
            )
        }
        return emptyList()
    }

    /**
     * Etkin sağlayıcıları sabit sırayla (1. NoSorgulama, 2. KiminTelefonu, 3. Şikayetvar)
     * yalnızca SOCKS5h tüneli üzerinden sorgular.
     *
     * Veri minimizasyonu: Spam kanıtı bulunduğunda sonraki sağlayıcılara numara gönderilmez.
     * Fail-closed: Proxy/Orbot erişilemezse doğrudan bağlantıya düşülmez.
     */
    fun lookup(
        rawNumber: String?,
        settings: FilterSettings,
        totalTimeoutMs: Long = CALL_TOTAL_TIMEOUT_MS,
        stopOnSpam: Boolean = true,
        fetcher: ((url: String, remainingTimeoutMs: Int) -> HttpResponseData)? = null
    ): OnlineLookupResult {
        val queryNumber = formatTrQueryNumber(rawNumber)
            ?: return OnlineLookupResult(
                isSpam = false,
                reason = "Çevrimiçi sorgu kapsamı dışı",
                hasConclusiveSource = false,
                sourceResults = emptyList()
            )

        // Sabit, deterministik sağlayıcı önceliği (kuruluma özgü rastgele sıralama yapılmaz)
        val enabledSources = buildList {
            if (settings.useNoSorgulama) add(LookupSource.NOSORGULAMA)
            if (settings.useKiminTelefonu) add(LookupSource.KIMINTELEFONU)
            if (settings.useSikayetvar) add(LookupSource.SIKAYETVAR)
        }
        if (enabledSources.isEmpty()) {
            return OnlineLookupResult(
                isSpam = false,
                reason = "Etkin çevrimiçi kaynak yok",
                hasConclusiveSource = false,
                sourceResults = emptyList()
            )
        }

        val proxyEndpoint = ProxyTunnel.resolveEndpoint(settings)
            ?: return OnlineLookupResult(
                isSpam = false,
                reason = "İzin Verildi (Geçersiz SOCKS5h Proxy Ayarı — Doğrudan Bağlantı Yok)",
                hasConclusiveSource = false,
                sourceResults = emptyList()
            )

        val effectiveFetcher: (String, Int) -> HttpResponseData = fetcher ?: { url, remainingMs ->
            val connectMs = minOf(PROXY_CONNECT_TIMEOUT_MS, remainingMs).coerceAtLeast(100)
            val readMs = minOf(PROXY_READ_TIMEOUT_MS, remainingMs).coerceAtLeast(100)
            ProxyTunnel.httpsGetViaSocks5h(
                urlString = url,
                endpoint = proxyEndpoint,
                connectTimeoutMs = connectMs,
                readTimeoutMs = readMs,
                maxCompressedBytes = MAX_COMPRESSED_BYTES,
                maxResponseBytes = MAX_RESPONSE_BYTES
            )
        }

        val collected = ArrayList<SourceLookupResult>(enabledSources.size)
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(totalTimeoutMs.coerceAtLeast(150L))
        var timedOut = false

        for (source in enabledSources) {
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
            if (remainingMs < MIN_REMAINING_BUDGET_MS) {
                timedOut = true
                break
            }
            val result = querySingleSource(source, queryNumber, remainingMs.toInt(), effectiveFetcher)
            collected.add(result)
            if (stopOnSpam && result.outcome == LookupOutcome.SPAM) {
                break
            }
        }

        val spamHits = collected.filter { it.outcome == LookupOutcome.SPAM }
        if (spamHits.isNotEmpty()) {
            val summary = spamHits.joinToString(" + ") { it.detail }
            return OnlineLookupResult(
                isSpam = true,
                reason = "Çevrimiçi Spam ($summary)",
                hasConclusiveSource = true,
                sourceResults = collected,
                timedOut = timedOut
            )
        }

        val hasCleanSource = collected.any { it.outcome == LookupOutcome.CLEAN }
        val reason = when {
            hasCleanSource -> "Temiz (Tor / SOCKS5h)"
            timedOut -> "İzin Verildi (Tor / Proxy Zaman Aşımı)"
            else -> "İzin Verildi (Orbot / Proxy Erişilemedi — Doğrudan Bağlantı Yok)"
        }
        return OnlineLookupResult(
            isSpam = false,
            reason = reason,
            hasConclusiveSource = hasCleanSource,
            sourceResults = collected,
            timedOut = timedOut
        )
    }

    internal fun querySingleSource(
        source: LookupSource,
        queryNumber: String,
        remainingTimeoutMs: Int,
        fetcher: (url: String, remainingTimeoutMs: Int) -> HttpResponseData
    ): SourceLookupResult {
        return try {
            when (source) {
                LookupSource.NOSORGULAMA -> {
                    val response = fetcher("https://www.nosorgulama.com/tel/$queryNumber", remainingTimeoutMs)
                    parseNoSorgulama(response)
                }
                LookupSource.KIMINTELEFONU -> {
                    val response = fetcher("https://www.kimintelefonu.com/arama2.php?tel=$queryNumber", remainingTimeoutMs)
                    parseKiminTelefonu(response)
                }
                LookupSource.SIKAYETVAR -> {
                    val response = fetcher("https://www.sikayetvar.com/$queryNumber", remainingTimeoutMs)
                    parseSikayetvar(response, queryNumber)
                }
                LookupSource.TRUECALLER -> {
                    SourceLookupResult(
                        source = LookupSource.TRUECALLER,
                        outcome = LookupOutcome.ERROR,
                        detail = "Tarayıcı kısayolu ile desteklenir"
                    )
                }
            }
        } catch (_: Exception) {
            SourceLookupResult(
                source = source,
                outcome = LookupOutcome.ERROR,
                detail = "${source.displayName}: Erişilemedi"
            )
        }
    }

    internal fun parseNoSorgulama(response: HttpResponseData): SourceLookupResult {
        if (response.statusCode == 404) {
            return SourceLookupResult(LookupSource.NOSORGULAMA, LookupOutcome.CLEAN, "NoSorgulama: Kayıt yok")
        }
        if (response.statusCode != 200 || isAntiBotResponse(response.statusCode, response.body)) {
            return SourceLookupResult(
                LookupSource.NOSORGULAMA,
                LookupOutcome.ERROR,
                "NoSorgulama: HTTP ${response.statusCode}"
            )
        }

        val html = response.body
        val commentCount = extractNoSorgulamaCommentCount(html)
        val hasNegativeBanner = NOSORGULAMA_NEGATIVE_BANNER.containsMatchIn(html)
        val hasPositiveBanner = NOSORGULAMA_POSITIVE_BANNER.containsMatchIn(html)
        val title = extractTitle(html)
        val normalizedTitle = foldTurkish(title)
        val hasWarningTitle = normalizedTitle.contains("uyari") ||
            normalizedTitle.contains("tehlikeli") ||
            normalizedTitle.contains("supheli")

        val dangerousBadges = NOSORGULAMA_DANGEROUS_BADGE.findAll(html).take(MAX_COMMENTS_SCANNED).count()
        val safeBadges = NOSORGULAMA_SAFE_BADGE.findAll(html).take(MAX_COMMENTS_SCANNED).count()

        var spamComments = 0
        var safeComments = 0
        for (fragment in extractTagBodies(html, NOSORGULAMA_COMMENT_OPEN, "</p>")) {
            val text = foldTurkish(stripHtml(fragment))
            if (text.isBlank()) continue
            if (containsSpamKeyword(text)) {
                spamComments++
            } else if (containsSafeKeyword(text)) {
                safeComments++
            }
        }

        val isSpam = hasNegativeBanner ||
            (dangerousBadges >= 1 && dangerousBadges >= safeBadges) ||
            (hasWarningTitle && commentCount >= 1 && !hasPositiveBanner) ||
            (spamComments >= 2 && spamComments > safeComments)

        return if (isSpam) {
            val detail = if (commentCount > 0) {
                "NoSorgulama: Tehlikeli ($commentCount yorum)"
            } else {
                "NoSorgulama: Tehlikeli/Şüpheli"
            }
            SourceLookupResult(LookupSource.NOSORGULAMA, LookupOutcome.SPAM, detail)
        } else {
            SourceLookupResult(LookupSource.NOSORGULAMA, LookupOutcome.CLEAN, "NoSorgulama: Temiz")
        }
    }

    internal fun parseKiminTelefonu(response: HttpResponseData): SourceLookupResult {
        if (response.statusCode == 404) {
            return SourceLookupResult(LookupSource.KIMINTELEFONU, LookupOutcome.CLEAN, "KiminTelefonu: Kayıt yok")
        }
        if (response.statusCode != 200 || isAntiBotResponse(response.statusCode, response.body)) {
            return SourceLookupResult(
                LookupSource.KIMINTELEFONU,
                LookupOutcome.ERROR,
                "KiminTelefonu: HTTP ${response.statusCode}"
            )
        }

        val html = response.body
        val commentsSection = extractKiminTelefonuCommentsSection(html)
        if (commentsSection.isEmpty()) {
            return SourceLookupResult(LookupSource.KIMINTELEFONU, LookupOutcome.CLEAN, "KiminTelefonu: Yorum yok")
        }

        var spamComments = 0
        var safeComments = 0
        for (fragment in extractTagBodies(commentsSection, KIMINTELEFONU_REVIEW_OPEN, "</div>")) {
            val text = foldTurkish(stripHtml(fragment))
            if (text.isBlank()) continue
            if (containsSpamKeyword(text)) {
                spamComments++
            } else if (containsSafeKeyword(text)) {
                safeComments++
            }
        }

        return if (spamComments >= 1 && spamComments >= safeComments) {
            SourceLookupResult(
                LookupSource.KIMINTELEFONU,
                LookupOutcome.SPAM,
                "KiminTelefonu: $spamComments spam yorumu"
            )
        } else {
            SourceLookupResult(LookupSource.KIMINTELEFONU, LookupOutcome.CLEAN, "KiminTelefonu: Temiz")
        }
    }

    internal fun parseSikayetvar(response: HttpResponseData, queryNumber: String): SourceLookupResult {
        if (response.statusCode in 300..399 || response.statusCode == 404) {
            // Şikayetvar numara profili yoksa /sikayetler?k=... adresine 308 yönlendirmesi yapar
            return SourceLookupResult(LookupSource.SIKAYETVAR, LookupOutcome.CLEAN, "Şikayetvar: Kayıt yok")
        }
        if (response.statusCode != 200 || isAntiBotResponse(response.statusCode, response.body)) {
            return SourceLookupResult(
                LookupSource.SIKAYETVAR,
                LookupOutcome.ERROR,
                "Şikayetvar: HTTP ${response.statusCode}"
            )
        }

        val html = response.body
        val normalizedQuery = TrSpamEngine.normalizeTrNumber(queryNumber)
        val title = extractTitle(html)
        val pageMatchesNumber = title.contains(queryNumber) ||
            (normalizedQuery.isNotEmpty() && title.contains(normalizedQuery))
        if (!pageMatchesNumber) {
            return SourceLookupResult(LookupSource.SIKAYETVAR, LookupOutcome.CLEAN, "Şikayetvar: Eşleşme yok")
        }

        val complaintCount = extractSikayetvarComplaintCount(html, queryNumber, normalizedQuery)
        val foldedHtml = foldTurkish(html)
        val hasSpamCategory = foldedHtml.contains("istenmeyen aramalar") ||
            foldedHtml.contains("\"dolandiricilik\"") ||
            foldedHtml.contains("\\\"dolandiricilik\\\"") ||
            foldedHtml.contains("dolandiriciligi")

        val isSpam = (hasSpamCategory && complaintCount >= 1) ||
            complaintCount >= SIKAYETVAR_COMPLAINT_THRESHOLD

        return if (isSpam) {
            val tag = if (hasSpamCategory) " (İstenmeyen/Dolandırıcılık)" else ""
            SourceLookupResult(
                LookupSource.SIKAYETVAR,
                LookupOutcome.SPAM,
                "Şikayetvar: $complaintCount şikayet$tag"
            )
        } else {
            SourceLookupResult(LookupSource.SIKAYETVAR, LookupOutcome.CLEAN, "Şikayetvar: Temiz")
        }
    }

    internal fun isAntiBotResponse(statusCode: Int, body: String): Boolean {
        if (statusCode == 403 || statusCode == 429 || statusCode == 503) return true
        val lower = body.take(16_384).lowercase(Locale.ROOT)
        return ANTI_BOT_MARKERS.any { lower.contains(it) }
    }

    internal fun foldTurkish(text: String): String {
        val sb = StringBuilder(text.length)
        for (ch in text) {
            when (ch) {
                'İ', 'I', 'ı' -> sb.append('i')
                'Ş', 'ş' -> sb.append('s')
                'Ğ', 'ğ' -> sb.append('g')
                'Ü', 'ü' -> sb.append('u')
                'Ö', 'ö' -> sb.append('o')
                'Ç', 'ç' -> sb.append('c')
                else -> sb.append(ch.lowercaseChar())
            }
        }
        return sb.toString()
    }

    private fun extractTitle(html: String): String {
        val openIdx = html.indexOf("<title", ignoreCase = true)
        if (openIdx < 0) return ""
        val contentStart = html.indexOf('>', openIdx)
        if (contentStart < 0 || contentStart - openIdx > 128) return ""
        val closeIdx = html.indexOf("</title>", contentStart + 1, ignoreCase = true)
        if (closeIdx < 0 || closeIdx - contentStart > 512) return ""
        return html.substring(contentStart + 1, closeIdx)
    }

    private fun extractTagBodies(
        html: String,
        openTagRegex: Regex,
        closingTag: String
    ): List<String> {
        val results = ArrayList<String>()
        for (match in openTagRegex.findAll(html)) {
            if (results.size >= MAX_COMMENTS_SCANNED) break
            val contentStart = match.range.last + 1
            if (contentStart >= html.length) break
            val closeIdx = html.indexOf(closingTag, contentStart, ignoreCase = true)
            if (closeIdx < 0) break
            val end = minOf(closeIdx, contentStart + MAX_COMMENT_BLOCK_CHARS)
            results.add(html.substring(contentStart, end))
        }
        return results
    }

    private fun extractNoSorgulamaCommentCount(html: String): Int {
        val hiddenMatch = NOSORGULAMA_COUNT_HIDDEN.find(html)
        if (hiddenMatch != null) {
            val raw = hiddenMatch.groupValues[1].ifEmpty { hiddenMatch.groupValues[2] }
            raw.toIntOrNull()?.let { return it }
        }
        val spanMatch = NOSORGULAMA_COUNT_SPAN.find(html)
        if (spanMatch != null) {
            spanMatch.groupValues[1].toIntOrNull()?.let { return it }
        }
        return 0
    }

    private fun extractKiminTelefonuCommentsSection(html: String): String {
        val startIdx = html.indexOf("id=\"yorumlar\"", ignoreCase = true)
            .takeIf { it >= 0 }
            ?: html.indexOf("id='yorumlar'", ignoreCase = true)
        if (startIdx < 0) return ""
        val endIdx = html.indexOf("id=\"yorumyap\"", startIdx, ignoreCase = true)
            .takeIf { it >= 0 }
            ?: html.indexOf("id='yorumyap'", startIdx, ignoreCase = true)
            .takeIf { it >= 0 }
            ?: (startIdx + 32_768).coerceAtMost(html.length)
        return html.substring(startIdx, endIdx)
    }

    private fun extractSikayetvarComplaintCount(
        html: String,
        queryNumber: String,
        normalizedQuery: String
    ): Int {
        fun parseCount(rawToken: String): Int? {
            val digits = rawToken.replace(".", "")
            if (digits == queryNumber || digits == normalizedQuery) return null
            return digits.toIntOrNull()
        }

        for (match in SIKAYETVAR_COUNT_HTML.findAll(html)) {
            parseCount(match.groupValues[1])?.let { return it }
        }
        for (match in SIKAYETVAR_COUNT_RSC.findAll(html)) {
            parseCount(match.groupValues[1])?.let { return it }
        }
        return 0
    }

    private fun containsSpamKeyword(foldedText: String): Boolean {
        return SPAM_KEYWORDS.any { foldedText.contains(it) }
    }

    private fun containsSafeKeyword(foldedText: String): Boolean {
        return SAFE_KEYWORDS.any { foldedText.contains(it) }
    }

    private fun stripHtml(htmlFragment: String): String {
        return htmlFragment
            .replace(HTML_TAG_REGEX, " ")
            .replace("&nbsp;", " ")
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace(WHITESPACE_REGEX, " ")
            .trim()
    }
}
