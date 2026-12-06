package com.privacy.trspamshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OnlineSpamLookupTest {

    @Test
    fun formatTrQueryNumber_formatsValidTurkishNumbersAndRejectsShortAndForeign() {
        assertEquals("05331234567", OnlineSpamLookup.formatTrQueryNumber("+90 533 123 45 67"))
        assertEquals("02129950645", OnlineSpamLookup.formatTrQueryNumber("0090 212 995 06 45"))
        assertEquals("08507711672", OnlineSpamLookup.formatTrQueryNumber("0850 771 16 72"))
        assertEquals("4441444", OnlineSpamLookup.formatTrQueryNumber("0444 1 444"))

        // Kısa kodlar, acil numaralar ve yurt dışı numaralar çevrimiçi sorgulanmamalıdır
        assertNull(OnlineSpamLookup.formatTrQueryNumber("112"))
        assertNull(OnlineSpamLookup.formatTrQueryNumber("155"))
        assertNull(OnlineSpamLookup.formatTrQueryNumber("532"))
        assertNull(OnlineSpamLookup.formatTrQueryNumber("+44 20 7946 0958"))
        assertNull(OnlineSpamLookup.formatTrQueryNumber("0049 30 123456"))
        assertNull(OnlineSpamLookup.formatTrQueryNumber("private"))
        assertNull(OnlineSpamLookup.formatTrQueryNumber(""))
    }

    @Test
    fun buildBrowserLookupLinks_buildsAllFourSourcesForTrNumbersAndTruecallerForForeign() {
        val trLinks = OnlineSpamLookup.buildBrowserLookupLinks("+90 212 995 06 45")
        assertEquals(4, trLinks.size)
        assertEquals("https://www.nosorgulama.com/tel/02129950645", trLinks[0].url)
        assertEquals("https://www.kimintelefonu.com/arama2.php?tel=02129950645", trLinks[1].url)
        assertEquals("https://www.sikayetvar.com/02129950645", trLinks[2].url)
        assertEquals("https://www.truecaller.com/search/tr/2129950645", trLinks[3].url)

        val foreignLinks = OnlineSpamLookup.buildBrowserLookupLinks("+44 20 7946 0958")
        assertEquals(1, foreignLinks.size)
        assertEquals(LookupSource.TRUECALLER, foreignLinks[0].source)
        assertEquals("https://www.truecaller.com/search/global/442079460958", foreignLinks[0].url)

        val foreign00Links = OnlineSpamLookup.buildBrowserLookupLinks("0049 30 123456")
        assertEquals(1, foreign00Links.size)
        assertEquals("https://www.truecaller.com/search/global/4930123456", foreign00Links[0].url)

        // E.164 üst sınırını (>15 rakam) aşan girdiler reddedilmelidir
        assertTrue(OnlineSpamLookup.buildBrowserLookupLinks("+1234567890123456789").isEmpty())
        assertTrue(OnlineSpamLookup.buildBrowserLookupLinks("112").isEmpty())
        assertTrue(OnlineSpamLookup.buildBrowserLookupLinks("Gizli Numara").isEmpty())
    }

    @Test
    fun urlAllowlist_enforcesStrictHttpsAndAllowedHostsOnly() {
        assertTrue(OnlineSpamLookup.isAllowedHttpUrl("https://www.nosorgulama.com/tel/02129950645"))
        assertTrue(OnlineSpamLookup.isAllowedHttpUrl("https://www.kimintelefonu.com/arama2.php?tel=02129950645"))
        assertTrue(OnlineSpamLookup.isAllowedHttpUrl("https://www.sikayetvar.com/02129950645"))
        assertFalse(OnlineSpamLookup.isAllowedHttpUrl("https://www.truecaller.com/search/tr/2129950645"))
        assertTrue(OnlineSpamLookup.isAllowedBrowserUrl("https://www.truecaller.com/search/tr/2129950645"))

        // Cleartext HTTP, bilinmeyen host, özel port ve userinfo reddedilmelidir
        assertFalse(OnlineSpamLookup.isAllowedHttpUrl("http://www.nosorgulama.com/tel/02129950645"))
        assertFalse(OnlineSpamLookup.isAllowedBrowserUrl("http://www.truecaller.com/search/tr/2129950645"))
        assertFalse(OnlineSpamLookup.isAllowedBrowserUrl("https://evil.example.com/tel/02129950645"))
        assertFalse(OnlineSpamLookup.isAllowedBrowserUrl("https://www.nosorgulama.com:8443/tel/02129950645"))
        assertFalse(OnlineSpamLookup.isAllowedBrowserUrl("https://attacker@www.nosorgulama.com/tel/02129950645"))
        assertFalse(OnlineSpamLookup.isAllowedBrowserUrl("javascript:alert(1)"))
    }

    @Test
    fun parseNoSorgulama_distinguishesSpamCleanAndAntiBot() {
        val spamHtml = """
            <html><head><title>08507711672 UYARI! Şüpheli Numara | 1 YORUM VAR</title></head>
            <body>
              <div id="infoTel" class="phone-general-info layout negative"></div>
              <span class='tehlikeli'>Tehlikeli Numara</span>
              <p class="comment_text">dolandırıcı açmayın dikkatli olun</p>
              <input type="hidden" value="1" id="hcountyorum" />
            </body></html>
        """.trimIndent()
        val spamRes = OnlineSpamLookup.parseNoSorgulama(HttpResponseData(200, null, spamHtml))
        assertEquals(LookupOutcome.SPAM, spamRes.outcome)
        assertTrue(spamRes.detail.contains("1 yorum"))

        val cleanHtml = """
            <html><head><title>03120000001 Neden Arıyor? ...</title></head>
            <body>
              <p class="info">Bu numaranın burada gösterimi tehlikeli bir arayan olduğu anlamına gelmemekte.</p>
              <input type="hidden" value="0" id="hcountyorum" />
            </body></html>
        """.trimIndent()
        val cleanRes = OnlineSpamLookup.parseNoSorgulama(HttpResponseData(200, null, cleanHtml))
        assertEquals(LookupOutcome.CLEAN, cleanRes.outcome)

        val challengeRes = OnlineSpamLookup.parseNoSorgulama(
            HttpResponseData(403, null, "<html><title>Just a moment...</title>cf-turnstile</html>")
        )
        assertEquals(LookupOutcome.ERROR, challengeRes.outcome)
    }

    @Test
    fun parseKiminTelefonu_isolatesNumberCommentsAndIgnoresSidebar() {
        val spamHtml = """
            <div class="customer-review" id="yorumlar">
              <div class="review-list">
                <div class="review-post"><p>Dolandirici hukuk falan diyor hikaye</p></div>
              </div>
              <div class="panel-body" id="yorumyap"></div>
            </div>
        """.trimIndent()
        val spamRes = OnlineSpamLookup.parseKiminTelefonu(HttpResponseData(200, null, spamHtml))
        assertEquals(LookupOutcome.SPAM, spamRes.outcome)

        // Yan menüdeki başka numaraların "dolandırıcı" yorumları bu numarayı spam saymamalıdır
        val cleanWithSpamSidebar = """
            <div class="customer-review" id="yorumlar">
              <div class="review-list"></div>
              <div class="panel-body" id="yorumyap"></div>
            </div>
            <div class="well-box">
              <h2>Son Yapılan Yorumlar</h2>
              <div>(021299506**) - Dolandirici açmayın bahis sitesi</div>
            </div>
        """.trimIndent()
        val cleanRes = OnlineSpamLookup.parseKiminTelefonu(HttpResponseData(200, null, cleanWithSpamSidebar))
        assertEquals(LookupOutcome.CLEAN, cleanRes.outcome)
    }

    @Test
    fun parseSikayetvar_handlesSpamCategoryThresholdRedirectsAndMetaNumbers() {
        val spamHtml = """
            <html><head>
              <title>03125242987 Şikayet ve Yorumları - Şikayetvar</title>
              <meta name="description" content="03125242987 şikayet, iletişim"/>
            </head><body>
              <div class="font-medium text-zinc-500 lg:text-lg">19 şikayet</div>
              <script>{"fixedCategories":[{"id":1973,"name":"İstenmeyen Aramalar"}]}</script>
            </body></html>
        """.trimIndent()
        val spamRes = OnlineSpamLookup.parseSikayetvar(
            HttpResponseData(200, null, spamHtml),
            "03125242987"
        )
        assertEquals(LookupOutcome.SPAM, spamRes.outcome)
        assertTrue(spamRes.detail.contains("19 şikayet"))

        // Tek şikayeti olan ve spam/dolandırıcılık kategorisi olmayan banka numarası temiz sayılmalıdır
        val singleNonSpamHtml = """
            <html><head>
              <title>08502220000 Şikayet ve Yorumları - Şikayetvar</title>
              <meta name="description" content="08502220000 şikayet, iletişim"/>
            </head><body>
              <div class="font-medium">1 şikayet</div>
            </body></html>
        """.trimIndent()
        val bankRes = OnlineSpamLookup.parseSikayetvar(
            HttpResponseData(200, null, singleNonSpamHtml),
            "08502220000"
        )
        assertEquals(LookupOutcome.CLEAN, bankRes.outcome)

        // Numara kaydı yoksa Şikayetvar 308 yönlendirmesi döner -> Temiz
        val redirectRes = OnlineSpamLookup.parseSikayetvar(
            HttpResponseData(308, "/sikayetler?k=03120000001", ""),
            "03120000001"
        )
        assertEquals(LookupOutcome.CLEAN, redirectRes.outcome)
    }

    @Test
    fun lookup_queriesSequentiallyStopsOnFirstSpamAndFailsOpenOnTimeout() {
        val settings = FilterSettings(
            onlineLookupEnabled = true,
            useNoSorgulama = true,
            useKiminTelefonu = true,
            useSikayetvar = true
        )

        // Veri minimizasyonu: 1. sağlayıcı (NoSorgulama) spam döndürdüğünde 2. ve 3. sağlayıcıya istek gitmemelidir
        val queriedUrls = ArrayList<String>()
        val spamResult = OnlineSpamLookup.lookup(
            rawNumber = "02129950645",
            settings = settings,
            totalTimeoutMs = 2_000L,
            stopOnSpam = true
        ) { url, _ ->
            queriedUrls.add(url)
            HttpResponseData(
                200,
                null,
                """<div id="infoTel" class="phone-general-info layout negative"></div><input type="hidden" value="4" id="hcountyorum" />"""
            )
        }
        assertTrue(spamResult.isSpam)
        assertTrue(spamResult.hasConclusiveSource)
        assertEquals(1, queriedUrls.size)
        assertTrue(queriedUrls[0].contains("nosorgulama.com"))

        // İlk sağlayıcı temiz/yok dönerse sabit sırayla (NoSorgulama -> KiminTelefonu -> Şikayetvar) ilerlemelidir
        val orderUrls = ArrayList<String>()
        val cleanAll = OnlineSpamLookup.lookup(
            rawNumber = "05331234567",
            settings = settings,
            totalTimeoutMs = 2_000L,
            stopOnSpam = true
        ) { url, _ ->
            orderUrls.add(url)
            if (url.contains("sikayetvar.com")) {
                HttpResponseData(308, "/sikayetler?k=05331234567", "")
            } else {
                HttpResponseData(200, null, "<html><input type='hidden' value='0' id='hcountyorum' /></html>")
            }
        }
        assertFalse(cleanAll.isSpam)
        assertTrue(cleanAll.hasConclusiveSource)
        assertEquals(3, orderUrls.size)
        assertTrue(orderUrls[0].contains("nosorgulama.com"))
        assertTrue(orderUrls[1].contains("kimintelefonu.com"))
        assertTrue(orderUrls[2].contains("sikayetvar.com"))

        // Zaman aşımı bütçesi dolduğunda fail-open izin verilmeli ve temiz önbelleğe yazılmamalıdır
        val timedOut = OnlineSpamLookup.lookup(
            rawNumber = "05331234567",
            settings = settings,
            totalTimeoutMs = 200L,
            stopOnSpam = true
        ) { _, _ ->
            Thread.sleep(250L)
            throw RuntimeException("simulated timeout")
        }
        assertFalse(timedOut.isSpam)
        assertFalse(timedOut.hasConclusiveSource)
        assertTrue(timedOut.timedOut)
    }
}
