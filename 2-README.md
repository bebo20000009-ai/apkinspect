# apkinspect v0.4

One-file, offline, free APK inspector (Python 3 standard library only, no paid APIs, no network).
Everything it prints is HEURISTIC, NOT PROOF. Every finding carries a layer, a confidence level and a "verify" hint.

    python3 apkinspect.py app.apk                 # readable report
    python3 apkinspect.py app.apk --json          # for an AI / scripts
    python3 apkinspect.py app.apk --layer security --min-sev medium
    python3 apkinspect.py app.apk --adb           # also run on a connected phone/emulator (see limits)

Arabic: شغّل `python3 apkinspect.py app.apk` والأداة تفحص الـAPK من جوه وتطلع عيوب مرتبة بالخطورة، وكل ملاحظة لازم تتراجع قبل ما تتصدق.

## Layers
- manifest: debuggable/testOnly/backup/cleartext, exported components, deep links, task hijack, foreground-service types, targetSdk vs Play.
- security: signing (scheme, key size, debug key), secrets/JWT/Supabase keys, custom TrustManager/HostnameVerifier, WebView classes, dynamic code loading, weak crypto constants, outdated OkHttp.
- code: real DEX parsing (classes, method references, which of YOUR classes call a flagged API), pre-release libraries.
- performance: method count, oversized PNGs, duplicate files, unstripped .so, compressed resources.arsc, 16 KB page alignment, x86 libs.
- privacy / store-policy: SDK inventory (ads, analytics), AD_ID, IMEI/ANDROID_ID, unused sensitive permissions, Play rules.
- network: hosts found, http:// URLs, staging/dev URLs, Supabase/Firebase hosts.
- localization: strings missing per language in resources.arsc.
- localization (v0.3): Arabic text stored as presentation forms, leading-emoji strings, Latin placeholders in Arabic format strings, Arabic font glyph coverage (Arabic-Indic digits, ZWJ, NBSP), hard-coded Arabic string count.
- security (v0.3): custom-scheme deep links with no host/path, OAuth callbacks on custom schemes (App Links are safer).
- security / privacy / code / store-policy (v0.4): network security config parsed (per-domain cleartext, user-CA trust, debug-overrides); DEX field references (MODE_WORLD_READABLE/WRITEABLE, Build.SERIAL, ANDROID_ID); new method references (WebView.setWebContentsDebuggingEnabled, SecureRandom.setSeed, TelephonyManager.getSubscriberId/getImei/getMeid, Build.getSerial, deprecated FingerprintManager, getExternalStoragePublicDirectory); bare "AES"/"RSA"/"DES" cipher strings (defaults to ECB); `javascript:` URL strings; insecure `ws://` WebSocket URLs.
- manifest / store-policy (v0.4): maxSdkVersion, required hardware features (telephony/camera/GPS hide devices on Play), compatible-screens, accessibility service declaration, ACCESS_BACKGROUND_LOCATION without a location foreground service, code listing installed packages without a `<queries>` element.
- localization (v0.4): supportsRtl=false (or missing) while the app contains Arabic strings.
- performance / runtime-risk (v0.4): compressed .so files with extractNativeLibs=false (they fail to load).
- runtime (optional, --adb): install, cold start time, monkey test, logcat crashes/ANR/StrictMode/jank.

## False-positive control (v0.2)
1. Two independent manifest readers (by name and by resource id) must agree; a mismatch becomes a finding. If aapt/aapt2 is installed it is used as a third opinion.
2. Flagged API calls are checked against YOUR package: if only library classes call it, the finding is demoted to "[library only]".
3. A bare reference is never ranked high. Confidence labels: proven / referenced / referenced+own-caller / heuristic / measured.
4. Library-only WebView/TLS classes are reported as info, not as your bug.
5. Each finding prints a verify hint (aapt, jadx, device test). Always do it before changing code.

## What it CANNOT detect
Logic bugs and UI bugs; crashes, ANRs, jank and memory leaks unless you run --adb on a device (the --adb mode was written but NOT tested in the build environment, which has no adb); server-side flaws (Supabase RLS, Firebase rules, API auth); secrets fetched or decrypted at runtime; the caller of an API inside obfuscated code; native-code bugs; accessibility and UX problems; legal/licence issues. Caller attribution scans invoke instructions in your own classes only and can over- or under-match (lambdas, reflection). Field references (v0.4) prove a constant is touched, not which code touches it; PendingIntent mutability flags are not checked (flag values are not visible in method references); a network security config is found by its root tag in any binary XML under res/ (release builds rename res/xml paths).

## License
MIT. Free for everyone. Issues and pull requests welcome.
