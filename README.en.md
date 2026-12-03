# TRSpamShield

[Türkçe](README.md) | **English**

[![Get it on Obtainium](assets/badge_obtainium.svg)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.privacy.trspamshield%22%2C%22url%22%3A%22https%3A%2F%2Fcodefloe.com%2FBarisBayraktar%2FTRSpamShield%22%2C%22author%22%3A%22BarisBayraktar%22%2C%22name%22%3A%22TRSpamShield%22%2C%22overrideSource%22%3A%22Codeberg%22%7D)

A privacy-focused, 100% offline Android call-screening app that blocks Turkish GSM operators (**Türk Telekom, Turkcell, Vodafone**), TV & internet providers (**Digiturk, D-Smart, Superonline, Millenicom, Türksat Kablonet, TurkNet**), **0850 / 444 / 0800 / 0900** lines, optional **VoIP/dealer call-center blocks**, hidden numbers, and international calls.

## Features
- **Operator & TV/ISP Filters:** Blocks known outbound marketing and call-center number ranges.
- **Prefix Rules:** Individual toggles for `0850`, `444`, `0800 / 0900`, and hidden/private callers.
- **Optional VoIP / Dealer Blocks:** `0212 9xx/70x`, `0216 2xx/9xx`, and `0312 5xx/9xx` blocks are disabled by default due to their broad scope (hospitals, municipalities, and legitimate businesses may share these prefixes) and can be enabled on demand.
- **Whitelist & Contacts Protection:** Prioritizes your bank, courier, and saved contacts so they are never blocked. Blocked numbers can be whitelisted in one tap directly from the blocked-call log.
- **Contacts-Only Mode (Nuclear Mode):** Blocks all callers not in your contacts or whitelist when Contacts permission is granted. Automatically suspended for safety if Contacts permission is missing.
- **Custom Regex Rules & Live Number Tester:** Add validated custom regex rules (with ReDoS protection) and test any phone number live against your active rules.
- **Optional Biometric / PIN or 30-Digit AES Encrypted Backup:** Export and restore settings, custom regexes, and whitelist as `.trsb` files encrypted with a **30-digit random passphrase** (**PBKDF2-HMAC-SHA256, 250,000 iterations + AES-256-GCM with AAD**), or optionally enable **Biometric / Device PIN** to store the recovery key inside the hardware-backed **Android Keystore** for one-tap backup & restore (the 30-digit recovery code can be revealed via Biometric/PIN when moving to a new device; blocked call logs always stay on-device).
- Adapts to system light/dark theme and Material You dynamic colors.

## Privacy Guarantee
- **Zero Internet Permission:** `AndroidManifest.xml` does not declare `INTERNET` or any network permission.
- **100% Local Processing:** Call screening and the last 100 blocked-call entries are stored exclusively on your device (`tr_spam_shield_logs`) and excluded even from local device-to-device transfers.
- **Minimal Permissions:** Uses only optional `READ_CONTACTS` (for contacts protection) and Android's `ROLE_CALL_SCREENING` role.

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
