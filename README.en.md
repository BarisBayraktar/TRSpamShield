# TRSpamShield

[Türkçe](README.md) | **English**

[![Get it on Obtainium](assets/badge_obtainium.svg)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.privacy.trspamshield%22%2C%22url%22%3A%22https%3A%2F%2Fcodefloe.com%2FBarisBayraktar%2FTRSpamShield%22%2C%22author%22%3A%22BarisBayraktar%22%2C%22name%22%3A%22TRSpamShield%22%2C%22overrideSource%22%3A%22Codeberg%22%7D) [![Get it on Barış' F-Droid Repo](assets/badge_fdroid.svg)](https://barisbayraktar.codefloe.page/fdroid-repo/)

A privacy-focused, local-first Android call-screening app that blocks Turkish GSM operators (**Türk Telekom, Turkcell, Vodafone**), TV & internet providers (**Digiturk, D-Smart, Superonline, Millenicom, Türksat Kablonet, TurkNet**), **0850 / 444 / 0800 / 0900** lines, optional **VoIP/dealer call-center blocks**, hidden numbers, and international calls — with optional (**opt-in, off by default**) online fallback lookup and on-device TTL caching for unknown numbers.

## Features
- **Operator & TV/ISP Filters:** Blocks known outbound marketing and call-center number ranges.
- **Prefix Rules:** Individual toggles for `0850`, `444`, `0800 / 0900`, and hidden/private callers.
- **Optional VoIP / Dealer Blocks:** `0212 9xx/70x`, `0216 2xx/8xx/9xx`, and `0312 5xx/9xx` blocks are disabled by default due to their broad scope (hospitals, municipalities, and legitimate businesses may share these prefixes) and can be enabled on demand.
- **Whitelist & Contacts Protection:** Prioritizes your bank, courier, and saved contacts so they are never blocked. Blocked numbers can be whitelisted in one tap directly from the blocked-call log.
- **Contacts-Only Mode (Nuclear Mode):** Blocks all callers not in your contacts or whitelist when Contacts permission is granted. Automatically suspended for safety if Contacts permission is missing.
- **Optional Online Fallback Lookup (Off by Default / Opt-in):** For unknown Turkish numbers not matched by whitelist, contacts, local rules, or the on-device TTL cache (7 days for spam / 24h for clean), queries enabled providers sequentially in fixed priority order (**1. NoSorgulama → 2. KiminTelefonu → 3. Şikayetvar**, total budget `<= 3.8s`, *fail-open* for the call) exclusively over SOCKS5h — stopping immediately once spam is detected so subsequent providers never receive the number. Requires **`READ_CONTACTS` permission** and explicit privacy consent; automatically suspended if Contacts permission is missing.
- **Tor / Orbot SOCKS5h Only (No Direct Mode, Fail-Closed):** There is no direct (unproxied) internet code path for automatic online lookups. **Orbot / Tor (`127.0.0.1:9050` SOCKS5h)** is used by default (an explicit **Advanced: Custom SOCKS5h Proxy** toggle is available for power users). In Orbot mode, **RFC 1929** authentication (`<torS0X>0` with a fresh 128-bit random token per query) is **mandatory** for Tor stream/circuit isolation (`IsolateSOCKSAuth`; `NO AUTH` is rejected), target hostnames are resolved remotely via SOCKS5 `ATYP=0x03` (no local destination DNS), and if Orbot is unavailable lookups fail closed without ever falling back to a direct connection.
- **One-Tap Browser Lookup (`ACTION_VIEW`):** Works even when online lookup is disabled — open any number from the Live Number Tester or Blocked Calls Log directly in your browser on **NoSorgulama, KiminTelefonu, Şikayetvar, or Truecaller** *(Truecaller does not offer a public free lookup API, so it is supported via browser shortcut)*.
- **Custom Regex Rules & Live Number Tester:** Add validated custom regex rules (with ReDoS protection) and test any phone number live against both local rules and (when enabled) online sources.
- **Optional Biometric / PIN or 30-Digit AES Encrypted Backup:** Export and restore settings, custom regexes, and whitelist as `.trsb` files encrypted with a **30-digit random passphrase** (**PBKDF2-HMAC-SHA256, 250,000 iterations + AES-256-GCM with AAD**), or optionally enable **Biometric / Device PIN** to store the recovery key inside **Android Keystore** (hardware-backed where supported by the device) for one-tap backup & restore (copied recovery codes are automatically cleared from the clipboard after 60 seconds; blocked call logs always stay on-device).
- Adapts to system light/dark theme and Material You dynamic colors.

## Privacy Guarantee
- **Opt-in Network Functionality (`INTERNET`) & Minimal Network Footprint:** Android grants `INTERNET` at installation because Android does not provide a runtime `INTERNET` permission. Automatic online lookup is **disabled by default** — in offline mode, zero network requests are made and no phone numbers leave the device. When explicitly enabled (and `READ_CONTACTS` is granted), TRSpamShield routes automatic lookup traffic exclusively through fail-closed Tor/Orbot SOCKS5h with remote DNS (`ATYP=0x03`), mandatory RFC 1929 per-lookup stream/circuit isolation, and HTTPS (`usesCleartextTraffic="false"` + `network_security_config.xml`, strict host allowlist, redirects disabled). It does not intentionally send an application-specific User-Agent, persistent device identifier, cookie, `Referer`, `Origin`, or `Accept-Language`, and invalidates TLS sessions after each lookup to avoid session reuse. The queried unknown telephone number is necessarily disclosed to the provider performing that lookup. Saved contacts (online fallback is automatically suspended without `READ_CONTACTS`), whitelisted numbers, emergency/short codes, and foreign numbers are never queried online.
- **Local-First Processing & Storage Scope:** Cloud backup (`allowBackup="false"`) is disabled. The last 100 blocked-call entries (`tr_spam_shield_logs`), the local lookup cache (`tr_spam_shield_cache`, keyed by per-device 256-bit salted SHA-256 hashes — no plaintext caller numbers stored), and the Keystore vault (`tr_spam_shield_vault`) are excluded even from Android device-to-device transfers. Only settings (`tr_spam_shield_prefs.xml`, which includes user-added whitelist entries and custom regex rules) are eligible for local device-to-device transfer. `FLAG_SECURE` protects the 30-digit recovery passphrase from screenshots/recordings while displayed, and copied recovery codes are automatically cleared from the clipboard after 60 seconds.
- **Minimal Permissions:** Uses optional `READ_CONTACTS` (for contacts protection, Contacts-Only Mode, and ensuring contacts are never sent to online lookup providers), install-time `INTERNET` (used only when opt-in Online Fallback Lookup is enabled), and Android's `ROLE_CALL_SCREENING` role.

### What Happens Without Orbot (Tor)?
- **Your IP is never exposed if Orbot is not installed or not running:** Even if Online Fallback Lookup is enabled, TRSpamShield contains **no direct (unproxied) internet code path**. It only attempts to connect to local loopback `127.0.0.1:9050`, immediately stops on `ECONNREFUSED`, and sends **zero external packets, no IP address, no DNS queries, and no phone numbers** off the device. All local blocking rules continue working normally and unknown calls ring normally (*fail-open* on the call).
- **To use Online Fallback with Orbot (without VPN conflicts):** Install **Orbot** (via F-Droid / Guardian Project / Obtainium) and configure two settings:
  1. Enable **Orbot Settings → General → Power User Mode** *(runs Tor as a local SOCKS5 proxy without taking Android's VPN slot, so it works alongside local VPN adblockers such as **BlockAds** or **Blokada**)*.
  2. Under **Orbot Settings → Debug** (or *Connectivity*), set **Tor SOCKS** to **`9050`** *(newer Orbot versions may default to `auto`; pin it to `9050` or enter the port shown on Orbot's `More` tab under "Advanced: Custom SOCKS5h Proxy")*.
  3. Tap **Start** on Orbot's main tab; if your adblocker interferes with Tor bootstrap, add **Orbot** to its app bypass / split-routing list.
- **GrapheneOS / CalyxOS / LineageOS note:** If your OS supports toggling per-app **Network** permission, you can keep Network permission revoked for OS-enforced offline mode. If you want to use Orbot and see `socket failed: EPERM`, enable *App Info → Permissions → Network* so TRSpamShield can reach local `127.0.0.1:9050`.

## Installation
- **Barış' F-Droid Repo (F-Droid / Droid-ify / Neo Store):** Open the [setup & QR page](https://barisbayraktar.codefloe.page/fdroid-repo/) or add manually:
  - Repo URL: `https://barisbayraktar.codefloe.page/fdroid-repo/repo`
  - Fingerprint (SHA-256): `C2:67:0C:2F:59:25:EA:99:7F:4C:24:81:1F:58:CD:C9:78:DE:7D:1E:4B:9E:23:10:40:08:4F:BC:64:91:FF:19`
- **Obtainium:** Tap the *Get it on Obtainium* badge above to track Codefloe releases directly.
- **Direct APK:** Download the signed `.apk` from [Codefloe Releases](https://codefloe.com/BarisBayraktar/TRSpamShield/releases).

## APK Signature Verification
Official CodeFloe releases are signed with the following persistent signing certificate (RSA-4096, `CN=TRSpamShield, O=BarisBayraktar, C=TR`):

- **Signing Certificate SHA-256 Fingerprint:**
  `27:1D:B2:0C:2A:BD:39:8C:06:C5:CF:E7:0B:B0:24:5F:8E:41:50:DA:7E:B5:B4:EA:A9:E0:C2:E9:D8:9C:86:19`

To verify a downloaded APK locally:
```bash
apksigner verify --print-certs app-release.apk
```

## Requirements
- **Android:** 10 (API 29) or higher
- **Build Environment:** JDK 17, Gradle 8.7+, Android SDK 35

## Build and Test
```bash
gradle testDebugUnitTest
gradle lintDebug
gradle assembleDebug
gradle assembleRelease # R8 code and resource shrinking build
```

## AI Disclosure
This project started from genuine problems I personally encountered and wanted to solve and share with others. I am an astrophysics student with no prior Android app development experience, so TRSpamShield was developed with substantial AI assistance under my direction, testing, review, and iteration.

For transparency, I host my AI-assisted software projects on CodeFloe, with a GitHub mirror where applicable, rather than on Codeberg. I reserve my Codeberg account for research and software that is non-AI-assisted or only lightly AI-assisted.

TRSpamShield remains free/libre software: its source code is public, its use of AI assistance is openly disclosed, and community review and contributions are welcome.

## License
This project is licensed under the [GNU AGPLv3](LICENSE).
