# TRSpamShield

[Türkçe](README.md) | **English**

[![Get it on Obtainium](assets/badge_obtainium.svg)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.privacy.trspamshield%22%2C%22url%22%3A%22https%3A%2F%2Fcodefloe.com%2FBarisBayraktar%2FTRSpamShield%22%2C%22author%22%3A%22BarisBayraktar%22%2C%22name%22%3A%22TRSpamShield%22%2C%22overrideSource%22%3A%22Codeberg%22%7D)

A privacy-focused, local-first Android call-screening app that blocks Turkish GSM operators (**Türk Telekom, Turkcell, Vodafone**), TV & internet providers (**Digiturk, D-Smart, Superonline, Millenicom, Türksat Kablonet, TurkNet**), **0850 / 444 / 0800 / 0900** lines, optional **VoIP/dealer call-center blocks**, hidden numbers, and international calls — with optional (**opt-in, off by default**) online fallback lookup and on-device TTL caching for unknown numbers.

## Features
- **Operator & TV/ISP Filters:** Blocks known outbound marketing and call-center number ranges.
- **Prefix Rules:** Individual toggles for `0850`, `444`, `0800 / 0900`, and hidden/private callers.
- **Optional VoIP / Dealer Blocks:** `0212 9xx/70x`, `0216 2xx/9xx`, and `0312 5xx/9xx` blocks are disabled by default due to their broad scope (hospitals, municipalities, and legitimate businesses may share these prefixes) and can be enabled on demand.
- **Whitelist & Contacts Protection:** Prioritizes your bank, courier, and saved contacts so they are never blocked. Blocked numbers can be whitelisted in one tap directly from the blocked-call log.
- **Contacts-Only Mode (Nuclear Mode):** Blocks all callers not in your contacts or whitelist when Contacts permission is granted. Automatically suspended for safety if Contacts permission is missing.
- **Optional Online Fallback Lookup (Off by Default / Opt-in):** For unknown Turkish numbers not matched by whitelist, contacts, local rules, or the on-device TTL cache (7 days for spam / 24h for clean), queries **NoSorgulama.com**, **KiminTelefonu.com**, and **Şikayetvar.com** in parallel with a strict `<= 2.5s` total timeout (*fail-open* so calls are never missed on slow networks).
- **One-Tap Browser Lookup (`ACTION_VIEW`):** Works even when online lookup is disabled — open any number from the Live Number Tester or Blocked Calls Log directly in your browser on **NoSorgulama, KiminTelefonu, Şikayetvar, or Truecaller** *(Truecaller does not offer a public free lookup API, so it is supported via browser shortcut)*.
- **Custom Regex Rules & Live Number Tester:** Add validated custom regex rules (with ReDoS protection) and test any phone number live against both local rules and (when enabled) online sources.
- **Optional Biometric / PIN or 30-Digit AES Encrypted Backup:** Export and restore settings, custom regexes, and whitelist as `.trsb` files encrypted with a **30-digit random passphrase** (**PBKDF2-HMAC-SHA256, 250,000 iterations + AES-256-GCM with AAD**), or optionally enable **Biometric / Device PIN** to store the recovery key inside the hardware-backed **Android Keystore** for one-tap backup & restore (the 30-digit recovery code can be revealed via Biometric/PIN when moving to a new device; blocked call logs always stay on-device).
- Adapts to system light/dark theme and Material You dynamic colors.

## Privacy Guarantee
- **Transparent Opt-in `INTERNET` Permission:** Shipped in a single APK; `INTERNET` is **never used while Online Fallback Lookup is off (the default)** — zero network requests are made. When explicitly enabled, HTTPS-only (`usesCleartextTraffic="false"` + `network_security_config.xml`, strict host allowlist) requests are sent exclusively for unknown Turkish numbers that miss whitelist, contacts, local rules, and local cache. Saved contacts (even if Contacts Protection is toggled off), whitelisted numbers, emergency/short codes, and foreign numbers are never queried online.
- **Local-First Processing & Salted Cache:** Call screening, the last 100 blocked-call entries (`tr_spam_shield_logs`), and the local lookup cache (`tr_spam_shield_cache`, keyed by per-device 256-bit salted SHA-256 hashes — no plaintext caller numbers stored) stay exclusively on your device and are excluded from cloud backup and device-to-device transfers. `FLAG_SECURE` protects the 30-digit recovery passphrase from screenshots and screen recordings while displayed.
- **Minimal Permissions:** Uses only optional `READ_CONTACTS` (for contacts protection), opt-in `INTERNET` (only when online fallback is enabled), and Android's `ROLE_CALL_SCREENING` role.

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

## License
This project is licensed under the [GNU AGPLv3](LICENSE).
