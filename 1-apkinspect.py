#!/usr/bin/env python3
"""apkinspect v0.4 - offline static inspector for Android APK files.
Finds subtle problems (config, secrets, signing, native libs, leftovers).
Pure Python 3 standard library. 'cryptography' is optional (richer cert info).
ALL FINDINGS ARE HEURISTIC, NOT PROOF. Usage: python3 apkinspect.py app.apk [--json] [--min-sev low]
"""
import sys, zipfile, struct, re, json, base64, argparse, collections, os

SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PLAY_TARGET = 36   # Play requires targetSdk 36 for new apps/updates since 2026-08-31 (support.google.com/googleplay/android-developer/answer/11926878)
findings = []
def add(sev, title, why, evidence=None, where=None, layer="manifest", conf="heuristic"):
    findings.append(dict(severity=sev, layer=layer, conf=conf, title=title, why=why, evidence=(evidence or [])[:8] if isinstance(evidence, list) else ([evidence] if evidence else []), where=where))

# ---------- binary XML (AXML) ----------
def _pool(d, off):
    t, hs, size, n, ns, flags, ss, st = struct.unpack_from("<HHIIIIII", d, off)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from("<%dI" % n, d, off + hs)
    base = off + ss
    out = []
    for o in offs:
        p = base + o
        try:
            if utf8:
                l = d[p]; p += 1 + (1 if l & 0x80 else 0)
                l2 = d[p]; p += 1
                if l2 & 0x80: l2 = ((l2 & 0x7f) << 8) | d[p]; p += 1
                out.append(d[p:p + l2].decode("utf-8", "replace"))
            else:
                l = struct.unpack_from("<H", d, p)[0]; p += 2
                if l & 0x8000: l = ((l & 0x7fff) << 16) | struct.unpack_from("<H", d, p)[0]; p += 2
                out.append(d[p:p + 2 * l].decode("utf-16le", "replace"))
        except Exception:
            out.append("")
    return out

RES = {0x0101000f: "debuggable", 0x01010010: "exported", 0x01010006: "permission", 0x01010003: "name",
       0x01010280: "allowBackup", 0x010104ec: "usesCleartextTraffic", 0x0101020c: "minSdkVersion",
       0x01010270: "targetSdkVersion", 0x01010527: "networkSecurityConfig", 0x0101021b: "versionCode",
       0x0101021c: "versionName", 0x01010272: "testOnly", 0x010104ea: "extractNativeLibs",
       0x010104eb: "fullBackupContent", 0x01010664: "dataExtractionRules", 0x01010025: "scheme",
       0x0101020d: "maxSdkVersion", 0x0101039f: "supportsRtl"}

def parse_axml(d):
    """Returns list of (tag, attrs dict, depth)."""
    if struct.unpack_from("<H", d, 0)[0] != 3: raise ValueError("not binary XML")
    off = 8; strings = []; resmap = []; out = []; depth = 0
    while off + 8 <= len(d):
        t, hs, size = struct.unpack_from("<HHI", d, off)
        if size == 0: break
        if t == 1: strings = _pool(d, off)
        elif t == 0x180: resmap = struct.unpack_from("<%dI" % ((size - 8) // 4), d, off + 8)
        elif t == 0x102:
            ns, name, astart, asize, cnt = struct.unpack_from("<iiHHH", d, off + 16)
            tag = strings[name] if 0 <= name < len(strings) else "?"
            attrs = {}
            ap = off + 16 + astart
            for i in range(cnt):
                ans, an, raw, vs, r0, dt, data = struct.unpack_from("<iiiHBBI", d, ap + i * 20)
                nm = strings[an] if 0 <= an < len(strings) and strings[an] else ""
                if not nm and an < len(resmap): nm = RES.get(resmap[an], hex(resmap[an]))
                if dt == 3: v = strings[raw] if 0 <= raw < len(strings) else ""
                elif dt == 0x12: v = (data != 0)
                elif dt in (0x10, 0x11): v = data if data < 2**31 else data - 2**32
                elif dt == 1: v = "@ref:0x%x" % data
                else: v = data
                attrs[nm] = v
            out.append((tag, attrs, depth)); depth += 1
        elif t == 0x103: depth -= 1
        off += size
    return out

# ---------- DEX / ARSC strings ----------
def dex_strings(d):
    if d[:3] != b"dex": return []
    n, o = struct.unpack_from("<II", d, 0x38)
    res = []
    for i in range(n):
        so = struct.unpack_from("<I", d, o + 4 * i)[0]
        p = so
        while d[p] & 0x80: p += 1
        p += 1
        e = d.index(b"\0", p)
        res.append(d[p:e].decode("utf-8", "replace"))
    return res

def arsc_strings(d):
    out = []
    try:
        off = 12
        t, hs, size = struct.unpack_from("<HHI", d, 0)
        off = hs
        while off + 8 <= len(d):
            t, hs, size = struct.unpack_from("<HHI", d, off)
            if t == 1: out += _pool(d, off)
            if size == 0: break
            off += size
    except Exception: pass
    return out

# ---------- patterns ----------
SECRET_PATTERNS = [
    ("Google API key", r"AIza[0-9A-Za-z_\-]{35}", "medium", "Google/Firebase API keys are often public by design, but must be restricted (package name + SHA-1, API list) in Google Cloud Console. Unrestricted keys can be abused for billing."),
    ("AWS access key id", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "critical", "AWS keys in an app can be extracted by anyone."),
    ("Private key block", r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----", "critical", "Private key material shipped in the app."),
    ("Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "critical", "Slack token in app."),
    ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36,}\b", "critical", "GitHub token in app."),
    ("Stripe live secret", r"\bsk_live_[0-9A-Za-z]{16,}", "critical", "Stripe secret key in app."),
    ("Generic bearer/secret assignment", r"(?i)\b(secret|passwd|password|api[_-]?secret|client_secret)\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-/+]{12,}", "medium", "Looks like a credential assignment (may be a false positive, e.g. a UI label)."),
]
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\\)]{4,}")
WS_RE = re.compile(r"\bws://[^\s\"'<>\\)]{4,}")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
NOISE_URL = ("schemas.android.com", "www.w3.org", "xmlns", "apache.org", "developer.android.com", "ns.adobe.com", "xml.org", "java.sun.com", "www.google.com/", "example.com", "play.google.com", "goo.gl", "github.com/", "kotlinlang.org", "developers.google.com", "firebase.google.com", "support.google.com", "docs.", "googleapis.com/auth", "android.com", "mozilla.org", "creativecommons", "opensource.org", "unicode.org", "www.slf4j.org", "bit.ly", "xmlpull.org", "g.co/", "http://www.google.com", "issuetracker.google.com", "ietf.org", "w3.org")
DANGEROUS = {
 "READ_SMS": "high", "SEND_SMS": "high", "RECEIVE_SMS": "high", "READ_CALL_LOG": "high", "WRITE_CALL_LOG": "high",
 "READ_CONTACTS": "medium", "WRITE_CONTACTS": "medium", "ACCESS_FINE_LOCATION": "medium", "ACCESS_BACKGROUND_LOCATION": "high",
 "RECORD_AUDIO": "medium", "CAMERA": "medium", "READ_EXTERNAL_STORAGE": "low", "WRITE_EXTERNAL_STORAGE": "low",
 "MANAGE_EXTERNAL_STORAGE": "high", "SYSTEM_ALERT_WINDOW": "high", "REQUEST_INSTALL_PACKAGES": "high",
 "QUERY_ALL_PACKAGES": "medium", "READ_PHONE_STATE": "medium", "GET_ACCOUNTS": "medium", "READ_PHONE_NUMBERS": "medium",
 "BIND_ACCESSIBILITY_SERVICE": "high", "READ_MEDIA_IMAGES": "low", "READ_MEDIA_VIDEO": "low", "READ_MEDIA_AUDIO": "low",
 "USE_FULL_SCREEN_INTENT": "low", "SCHEDULE_EXACT_ALARM": "low", "BLUETOOTH_SCAN": "low", "READ_CALENDAR": "medium",
 "ACCESS_COARSE_LOCATION": "low", "WRITE_SETTINGS": "medium", "REQUEST_DELETE_PACKAGES": "low", "FOREGROUND_SERVICE_MEDIA_PROJECTION": "medium",
}
DEBUG_LIBS = {"leakcanary": "LeakCanary", "com/facebook/stetho": "Stetho", "com/facebook/flipper": "Flipper", "com/readystatesoftware/chuck": "Chuck HTTP inspector", "com/chuckerteam": "Chucker HTTP inspector", "com/squareup/leakcanary": "LeakCanary", "com/github/pedrovgs/lynx": "Lynx", "com/facebook/soloader/": None}
WEBVIEW_HINTS = {
 "addJavascriptInterface": ("medium", "JS bridge exposed to web content; dangerous if the WebView ever loads untrusted pages."),
 "setAllowUniversalAccessFromFileURLs": ("high", "Lets file:// pages read any origin."),
 "setAllowFileAccessFromFileURLs": ("high", "Lets file:// pages read other local files."),
 "setJavaScriptEnabled": ("info", "WebView with JavaScript is used."),
 "onReceivedSslError": ("medium", "Class overrides SSL error handling; if it calls proceed() all certificate errors are ignored (cannot confirm from strings)."),
 "setMixedContentMode": ("low", "Mixed content mode configured; check it is not ALWAYS_ALLOW."),
}
TLS_HINTS = ["ALLOW_ALL_HOSTNAME_VERIFIER", "AllowAllHostnameVerifier", "TrustAllCerts", "trustAllCerts", "TrustAllManager", "NullHostnameVerifier", "setHostnameVerifier"]
LEFTOVER_RE = re.compile(r"(?i)(\.pdb$|\.map$|\.orig$|\.bak$|\.old$|\.tmp$|\.log$|(^|/)\.git|(^|/)\.env|\.jks$|\.keystore$|\.pem$|\.p12$|\.pfx$|(^|/)id_rsa|google-services\.json$|\.sql$|\.sqlite$|\.db$|(^|/)thumbs\.db$|\.ds_store$|(^|/)readme|(^|/)todo|(^|/)test[^/]*\.|\.psd$|\.ai$|\.sketch$|\.fig$|\.zip$|\.apk$|^$)")

def mask(s, keep=6):
    return s[:keep] + "..." + s[-3:] if len(s) > keep + 6 else s

def jwt_info(tok):
    try:
        p = tok.split(".")[1]; p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception: return None

# ---------- signing ----------
def parse_sig_block(raw, cd_off):
    res = {"ids": [], "certs": []}
    if cd_off < 32 or raw[cd_off - 16:cd_off] != b"APK Sig Block 42": return None
    size2 = struct.unpack_from("<Q", raw, cd_off - 24)[0]
    start = cd_off - size2 - 8
    p = start + 8; end = cd_off - 24
    while p < end:
        ln = struct.unpack_from("<Q", raw, p)[0]; id_ = struct.unpack_from("<I", raw, p + 8)[0]
        val = raw[p + 12:p + 8 + ln]; res["ids"].append(id_)
        if id_ in (0x7109871a, 0xf05368c0, 0x1b93ad61):
            try:
                q = 0; sl = struct.unpack_from("<I", val, q)[0]; q += 4  # signers seq
                sgl = struct.unpack_from("<I", val, q)[0]; q += 4        # signer
                sdl = struct.unpack_from("<I", val, q)[0]; q += 4        # signed data
                sd = val[q:q + sdl]; r = 0
                dl = struct.unpack_from("<I", sd, r)[0]; r += 4 + dl     # digests
                cl = struct.unpack_from("<I", sd, r)[0]; r += 4
                cend = r + cl
                while r < cend:
                    l = struct.unpack_from("<I", sd, r)[0]; res["certs"].append(sd[r + 4:r + 4 + l]); r += 4 + l
            except Exception: pass
        p += 8 + ln
    return res

def cert_summary(der):
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa, ec
        c = x509.load_der_x509_certificate(der)
        k = c.public_key()
        ks = ("RSA-%d" % k.key_size) if isinstance(k, rsa.RSAPublicKey) else k.__class__.__name__
        try: alg = c.signature_hash_algorithm.name
        except Exception: alg = "?"
        import datetime
        try: nb, na = c.not_valid_before_utc, c.not_valid_after_utc
        except Exception: nb, na = c.not_valid_before, c.not_valid_after
        return dict(subject=c.subject.rfc4514_string(), key=ks, sig_hash=alg, not_after=str(na), not_before=str(nb), self_issued=(c.subject == c.issuer))
    except ImportError:
        return dict(subject="(install 'cryptography' for details)", debug=(b"Android Debug" in der))

# ---------- main analysis ----------
def i2_idx(man, a):
    for k, (t, x, d) in enumerate(man):
        if x is a: return k
    return 0

def analyze(path, play_target=PLAY_TARGET):
    z = zipfile.ZipFile(path); names = z.namelist(); raw = open(path, "rb").read()
    info = {"file": os.path.basename(path), "size_bytes": len(raw), "entries": len(names)}
    is_aab = "BundleConfig.pb" in names or any(n.startswith("base/manifest") for n in names)
    if is_aab:
        add("info", "This is an AAB (app bundle)", "Manifest is protobuf, so manifest checks are SKIPPED. Inspect the APK produced from it for full results.")
    # --- manifest
    man = None
    if "AndroidManifest.xml" in names:
        try: man = parse_axml(z.read("AndroidManifest.xml"))
        except Exception as e: add("info", "Manifest could not be parsed", "Binary XML parse failed: %s. Manifest checks skipped." % e)
    sdk = {}; app = {}; perms = []
    if man:
        root = man[0][1]; info["package"] = root.get("package"); info["versionCode"] = root.get("versionCode"); info["versionName"] = root.get("versionName")
        for t, a, dpt in man:
            if t == "uses-sdk":
                sdk = {"min": a.get("minSdkVersion"), "target": a.get("targetSdkVersion"), "max": a.get("maxSdkVersion")}
        info["minSdk"], info["targetSdk"] = sdk.get("min"), sdk.get("target")
        tgt = sdk.get("target") if isinstance(sdk.get("target"), int) else None
        mn = sdk.get("min") if isinstance(sdk.get("min"), int) else None
        vn = str(root.get("versionName") or "")
        if re.search(r"(?i)(dev|debug|test|alpha|beta|snapshot|rc\d*)", vn): add("low", "Version name looks like a dev build: %s" % vn, "Users and stores will see this string. Check it is intended for release.")
        app = next((a for t, a, _ in man if t == "application"), {})
        if app.get("debuggable") is True: add("critical", "App is debuggable", "android:debuggable=true lets anyone attach a debugger, read app data via run-as and bypass protections. Google Play rejects it.", where="AndroidManifest")
        if app.get("testOnly") is True: add("high", "testOnly flag set", "Build marked test-only; Play Store rejects it and it can't be installed normally on some devices.", where="AndroidManifest")
        ct = app.get("usesCleartextTraffic")
        if ct is True: add("high", "Cleartext HTTP traffic explicitly allowed", "usesCleartextTraffic=true; traffic can be read/modified on the network.")
        elif ct is None and tgt is not None and tgt < 28: add("medium", "Cleartext allowed by default", "targetSdk < 28 allows cleartext HTTP by default.")
        if "networkSecurityConfig" not in app: add("low", "No network security config", "No pinning, no explicit rules. Fine for simple apps, but certificate pinning/user-CA rules are not set.")
        if tgt is not None:
            if tgt < play_target: add("high" if tgt < play_target - 1 else "medium", "targetSdk %d is below current Play requirement (%d)" % (tgt, play_target), "Google Play requires targetSdk %d for new apps and updates since 2026-08-31 (extension to 2026-11-01 possible). Not an issue for sideloading. Source: support.google.com/googleplay/android-developer/answer/11926878" % play_target)
        else: add("low", "targetSdk not found", "Could not read uses-sdk targetSdkVersion.")
        if mn is not None and mn < 24: add("low", "Very low minSdk (%d)" % mn, "Supports very old Android; more legacy security behaviour and test burden.")
        # permissions
        perms = [a.get("name", "") for t, a, _ in man if t in ("uses-permission", "uses-permission-sdk-23")]
        info["permissions"] = perms
        for p in perms:
            short = p.split(".")[-1]
            if short in DANGEROUS and p.startswith("android.permission."):
                add(DANGEROUS[short], "Permission: " + short, "Sensitive permission requested. Make sure a feature really needs it (store review and user trust).", [p])
        custom = [p for p in perms if not p.startswith("android.permission.") and not p.startswith("com.google.") and not p.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")]
        # components
        comps = []; stack = []
        for i, (t, a, dpt) in enumerate(man):
            if t in ("activity", "activity-alias", "service", "receiver", "provider"):
                has_if = False; is_launcher = False
                for t2, a2, d2 in man[i + 1:]:
                    if d2 <= dpt: break
                    if t2 == "intent-filter": has_if = True
                    if t2 == "category" and a2.get("name") == "android.intent.category.LAUNCHER": is_launcher = True
                comps.append((t, a, has_if, is_launcher))
        for t, a, has_if, is_launch in comps:
            nm = a.get("name", "?"); ex = a.get("exported")
            if ex is None and has_if and (tgt is None or tgt >= 31):
                add("high", "Component with intent-filter lacks android:exported", "On targetSdk>=31 this makes the app fail to install/build. %s %s" % (t, nm))
            elif ex is True and not a.get("permission") and not is_launch and has_if and any(c2 == "android.intent.category.BROWSABLE" for c2 in [x.get("name") for tt, x, dd in man[i2_idx(man, a):] if tt == "category"][:6]):
                add("low", "Deep-link entry point: %s" % nm, "Exported on purpose to receive links (e.g. OAuth callback). Make sure every link parameter is validated and tokens are not logged.", layer="security", conf="proven")
            elif ex is True and not a.get("permission") and not is_launch:
                sev = "high" if t in ("service", "provider") else "medium"
                if t == "provider" and a.get("grantUriPermissions") is True: sev = "high"
                add(sev, "Exported %s without permission" % t, "Any app on the device can call it. Verify it validates input / is meant to be public. (Library components like Firebase/WorkManager are often benign.)", [nm])
            if t == "provider" and a.get("grantUriPermissions") is True and ex is not False:
                pass
        # deep links
        schemes = [a.get("scheme") for t, a, _ in man if t == "data" and a.get("scheme")]
        bad = [s for s in schemes if s == "http"]
        if bad: add("low", "Deep link on plain http scheme", "An intent-filter handles http:// links; use https and verified App Links.")
        info["components"] = collections.Counter(c[0] for c in comps)
    # --- signing
    cd_off = None
    m = raw.rfind(b"PK\x05\x06")
    if m >= 0: cd_off = struct.unpack_from("<I", raw, m + 16)[0]
    sb = parse_sig_block(raw, cd_off) if cd_off else None
    v1 = any(re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n) for n in names)
    sigs = []
    if v1: sigs.append("v1")
    if sb:
        if 0x7109871a in sb["ids"]: sigs.append("v2")
        if 0xf05368c0 in sb["ids"]: sigs.append("v3")
        if 0x1b93ad61 in sb["ids"]: sigs.append("v3.1")
    info["signature_schemes"] = sigs
    if not sigs: add("high", "APK is unsigned", "No v1/v2/v3 signature found; Android will refuse to install it.")
    else:
        if not any(s.startswith("v2") or s.startswith("v3") for s in sigs):
            add("high", "Only v1 (JAR) signature", "v1-only signing is vulnerable to Janus-style tampering on old Android and is ignored for targetSdk>=30 installs requiring v2+.")
        elif "v3" not in sigs: add("low", "No v3 signature", "v3 enables key rotation. Optional but recommended.")
    certs = sb["certs"] if sb else []
    if not certs and v1:
        for n in names:
            if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n):
                try:
                    from cryptography.hazmat.primitives.serialization import pkcs7
                    certs = [c.public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER) for c in pkcs7.load_der_pkcs7_certificates(z.read(n))]
                except Exception: certs = [z.read(n)]
    for der in certs[:1]:
        cs = cert_summary(der); info["certificate"] = cs
        if cs.get("debug") or "Android Debug" in str(cs.get("subject", "")): add("critical", "Signed with the Android DEBUG key", "Debug keystore is public knowledge; anyone can sign updates that replace your app. Play rejects it.")
        if cs.get("key", "").startswith("RSA-") and int(cs["key"][4:]) < 2048: add("high", "Weak signing key (%s)" % cs["key"], "RSA keys under 2048 bits are weak.")
        if cs.get("sig_hash") in ("sha1", "md5"): add("medium", "Certificate uses %s hash" % cs["sig_hash"], "Weak digest in the certificate signature.")
        try:
            from datetime import datetime, timezone
            na = datetime.fromisoformat(cs["not_after"])
            yrs = (na - datetime.now(timezone.utc)).days / 365
            if yrs < 25 and False: pass
            if yrs < 0: add("high", "Signing certificate expired", "Expired cert: updates signed with it may be rejected by some stores.")
            elif yrs < 5: add("low", "Signing certificate expires in %.1f years" % yrs, "Play wants validity beyond 2033-10-22; short validity risks being locked out of updates.")
        except Exception: pass
    # --- native libs
    abis = collections.defaultdict(list)
    for n in names:
        m2 = re.match(r"lib/([^/]+)/(.+\.so)$", n)
        if m2: abis[m2.group(1)].append(n)
    info["native_abis"] = {k: len(v) for k, v in abis.items()}
    if abis:
        if "arm64-v8a" not in abis: add("high", "Native libs but no arm64-v8a", "Play requires 64-bit support; most phones run 64-bit only.", list(abis))
        else:
            missing = {os.path.basename(x) for x in abis.get("armeabi-v7a", [])} - {os.path.basename(x) for x in abis["arm64-v8a"]}
            if missing: add("medium", "32-bit libs missing a 64-bit version", "Libraries only in armeabi-v7a may crash on 64-bit-only devices.", sorted(missing))
        bad16 = []; unal = []
        for abi in ("arm64-v8a", "x86_64"):
            for n in abis.get(abi, []):
                zi = z.getinfo(n); data = z.read(n)
                if data[:4] != b"\x7fELF" or data[4] != 2: continue
                phoff = struct.unpack_from("<Q", data, 0x20)[0]; phes, phn = struct.unpack_from("<HH", data, 0x36)
                for i in range(phn):
                    pt, fl, po, pv, pp, pfs, pms, pal = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phes)
                    if pt == 1 and pal < 16384: bad16.append("%s (align 0x%x)" % (n, pal)); break
                if zi.compress_type == 0:
                    lho = zi.header_offset; fl_, el = struct.unpack_from("<HH", raw, lho + 26)
                    if (lho + 30 + fl_ + el) % 16384: unal.append(n)
        if not bad16 and not unal: add("info", "Native libs pass 16 KB checks", "Checked %d 64-bit .so files: ELF alignment and zip alignment OK." % sum(len(abis.get(a, [])) for a in ("arm64-v8a", "x86_64")))
        if bad16: add("high", "Native libs not 16 KB page-size compatible", "ELF LOAD segments aligned < 16384. Android 15+ devices with 16 KB pages may fail to load them; Play enforces 16 KB support for apps targeting Android 15+ since Nov 2025.", bad16)
        if unal: add("medium", "Uncompressed .so not 16 KB-aligned in the zip", "Re-zipalign with -P 16 (or use AGP 8.5.1+).", unal)
        if any(zi.compress_type != 0 for zi in z.infolist() if zi.filename.endswith(".so")) and (sdk.get("target") or 0) >= 23:
            pass
        if app.get("extractNativeLibs") is False:
            comp_so = [n for n in names if n.startswith("lib/") and n.endswith(".so") and z.getinfo(n).compress_type != 0]
            if comp_so: add("high", "Compressed .so files with extractNativeLibs=false", "With extractNativeLibs=false the system loads native libraries straight from the APK, so they must be stored uncompressed; compressed ones fail to load at runtime.", comp_so)
    # --- strings
    all_str = []
    for n in names:
        if re.match(r"classes\d*\.dex$", n):
            try:
                s = dex_strings(z.read(n)); all_str += [(n, x) for x in s]
            except Exception as e: add("info", "Could not parse " + n, str(e))
    n_dex = len(all_str)
    if "resources.arsc" in names: all_str += [("resources.arsc", x) for x in arsc_strings(z.read("resources.arsc"))]
    for n in names:
        if n.startswith("res/") and n.endswith(".xml") or n.startswith("assets/") and re.search(r"\.(json|xml|txt|properties|html|js|cfg|ini|yml|yaml|env)$", n):
            try:
                b = z.read(n)
                if b[:2] == b"\x03\x00":
                    for t, a, _ in parse_axml(b):
                        for v in a.values():
                            if isinstance(v, str) and len(v) > 6: all_str.append((n, v))
                elif len(b) < 3_000_000:
                    all_str += [(n, ln) for ln in b.decode("utf-8", "ignore").splitlines() if len(ln) > 6]
            except Exception: pass
    info["strings_scanned"] = len(all_str)
    seen = set(); urls = collections.defaultdict(set); ips = set(); jwts = {}; ws_urls = set()
    for src, s in all_str:
        for title, rx, sev, why in SECRET_PATTERNS:
            mm = re.search(rx, s)
            if mm and (title, mm.group(0)) not in seen:
                seen.add((title, mm.group(0)))
                add(sev, "Possible secret: " + title, why, ["%s in %s" % (mask(mm.group(0)), src)])
        for j in JWT_RE.findall(s):
            if j not in jwts: jwts[j] = src
        for u in URL_RE.findall(s):
            u = u.rstrip(".,;")
            if not any(x in u for x in NOISE_URL): urls[u].add(src)
        for u in WS_RE.findall(s):
            ws_urls.add(u.rstrip(".,;"))
        for ip in IP_RE.findall(s):
            if not ip.startswith(("0.", "127.", "255.")) and not re.match(r"^\d+\.\d+\.\d+\.\d+$", s.strip()) is None or ip.startswith(("10.", "192.168.")):
                if ip.count(".") == 3 and not ip.startswith(("0.", "255.")) and ip not in ("1.0.0.0",) and len(s) < 200: ips.add((ip, src))
    for j, src in jwts.items():
        p = jwt_info(j) or {}; role = p.get("role"); ref = p.get("ref")
        if role == "service_role": add("critical", "Supabase service_role key inside the app", "This key bypasses Row Level Security: full read/write of your whole database for anyone who unzips the APK. Rotate it NOW and remove it.", ["%s (ref=%s) in %s" % (mask(j, 10), ref, src)])
        elif role == "anon": add("info", "Supabase anon key in app (expected)", "The anon key is meant to be public, but is only safe if Row Level Security is ON for every table. This tool cannot check your RLS.", ["ref=%s in %s" % (ref, src)])
        else: add("medium", "Embedded JWT token", "A signed token is shipped inside the app. Decoded claims: %s" % json.dumps({k: p[k] for k in list(p)[:6]}), [mask(j, 10) + " in " + src])
    http = sorted(u for u in urls if u.startswith("http://") and not re.match(r"http://(localhost|127\.|10\.0\.2\.2)", u))
    if http: add("medium", "Plain http:// URLs in code/resources", "Cleartext endpoints (blocked by default on Android 9+ unless allowed). Check each is intended.", http)
    if ws_urls: add("medium", "Insecure ws:// WebSocket URLs", "WebSocket traffic without TLS can be read and modified on the network, including any auth token sent on connect. Use wss://.", sorted(ws_urls))
    loc = sorted(u for u in urls if re.match(r"https?://(localhost|127\.|10\.0\.2\.2|192\.168\.|10\.)", u))
    if loc: add("medium", "Local/dev URLs left in app", "Dev/emulator addresses shipped in a release build.", loc)
    dev = sorted(u for u in urls if re.search(r"(?i)^https?://([^/]*[.-])?(staging|stg|dev|sandbox|test|testing|qa|uat|ngrok|ngrok-free|trycloudflare|local)([.-][^/]*)?(/|$|:)", u) and ".pages.dev" not in u.split("/")[2])
    if dev: add("medium", "Staging/test-looking URLs", "Hostnames suggest a non-production environment.", dev)
    ipl = sorted({i for i, _ in ips})
    if ipl: add("low", "Hardcoded IP addresses", "Could be version strings (false positives common) or real servers.", ipl)
    hosts = collections.Counter(re.sub(r"^https?://([^/:]+).*", r"\1", u) for u in urls)
    info["url_hosts"] = dict(hosts.most_common(15))
    # webview / tls / debug libs (dex only)
    dx = [s for src, s in all_str if src.endswith(".dex")]
    dxset = set(dx)
    for k, (sev, why) in WEBVIEW_HINTS.items():
        if k in dxset: add(sev, "WebView hint: " + k, why + " Heuristic: string present in dex, usage not proven.")
    for k in TLS_HINTS:
        if k in dxset: add("medium", "TLS hint: " + k, "Name suggests hostname/cert verification may be weakened. Might come from a library. Heuristic.")
    for k, lab in DEBUG_LIBS.items():
        if lab and any(k in s for s in dx if s.startswith("L")):
            add("high", "Debug tool in release: " + lab, "Debug/inspection library classes found in the release dex. Normally debugImplementation only.")
    if any(s.endswith("/BuildConfig;") for s in dx): pass
    # --- leftovers / assets
    lo = [n for n in names if LEFTOVER_RE.search(n) and not n.startswith(("META-INF/com/android", "res/"))]
    if lo: add("medium", "Leftover/non-shipping files", "File names look like dev artefacts, keys, DBs, backups or sources. Heuristic by name only.", lo)
    meta = [n for n in names if n.startswith("META-INF/") and (n.endswith(".version") or "maven" in n)]
    big = sorted(((zi.file_size, zi.filename) for zi in z.infolist()), reverse=True)[:6]
    info["largest_files"] = [(f, s) for s, f in big]
    bigmedia = [(s, f) for s, f in big if s > 1_500_000 and not f.endswith((".dex", ".so", ".arsc"))]
    if bigmedia: add("low", "Very large asset files", "Large uncompressed resources inflate download size.", ["%s (%.1f MB)" % (f, s / 1e6) for s, f in bigmedia])
    crc = collections.defaultdict(list)
    for zi in z.infolist():
        if zi.file_size > 30000 and not zi.filename.endswith("/"): crc[(zi.CRC, zi.file_size)].append(zi.filename)
    dups = [v for v in crc.values() if len(v) > 1]
    if dups:
        wasted = sum(z.getinfo(v[0]).file_size * (len(v) - 1) for v in dups)
        add("low", "Duplicate files inside the APK (%.0f KB wasted)" % (wasted / 1024), "Identical content stored under several names (often density/theme copies).", [" == ".join(v[:3]) for v in dups])
    dexn = [n for n in names if re.match(r"classes\d*\.dex", n)]
    tot = sum(z.getinfo(n).file_size for n in dexn); info["dex_files"] = len(dexn)
    if not any("proguard" in n.lower() or "mapping" in n.lower() for n in names): pass
    # obfuscation hint
    cls = [s for s in dx if s.startswith("L") and s.endswith(";") and "/" in s]
    own = [c for c in cls if info.get("package") and c.startswith("L" + info["package"].replace(".", "/") + "/")]
    if own:
        readable = sum(1 for c in own if len(c.split("/")[-1]) > 3) / len(own)
        info["own_classes"] = len(own)
        if readable > 0.8 and len(own) > 30: add("low", "App code looks un-obfuscated (R8 shrink/obfuscate likely off)", "%d%% of your own class names are readable. Easier to reverse-engineer; R8 also shrinks size." % int(readable * 100))
    for n in ("DEPENDENCY_METADATA", "META-INF/com/android/build/gradle/app-metadata.properties"):
        pass
    if "assets/dexopt/baseline.prof" not in names and "assets/dexopt/baseline.profm" not in names:
        add("info", "No baseline profile", "Baseline profiles speed up first-start performance on Android 7+. Optional.")
    # --- v0.2 layers
    app_pkg = info.get("package")
    if man:
        manifest_layer(man, info, sdk, perms)
        verify_layer(z, path, info, man, app)
    deep = scan_dex_layer(z, names, info, app_pkg, perms, sdk, app)
    if deep:
        findings[:] = [f for f in findings if not f["title"].startswith(("WebView hint:", "TLS hint:"))]
        if man:
            refs = deep["refs"]
            if (("Landroid/content/pm/PackageManager;", "getInstalledPackages") in refs or ("Landroid/content/pm/PackageManager;", "getInstalledApplications") in refs) and not any(t == "queries" for t, _, _ in man) and not any(p.endswith("QUERY_ALL_PACKAGES") for p in perms):
                add("medium", "Code lists installed packages but manifest has no <queries>", "On targetSdk 30+ getInstalledPackages/getInstalledApplications return almost nothing without a <queries> element (or QUERY_ALL_PACKAGES, which Play restricts). Whatever this code powers will silently see an empty list.", layer="runtime-risk", conf="heuristic")
    locales_layer(z, names, info)
    rtl_layer(z, names, info, man)
    network_config_layer(z, names, info)
    perf_layer(z, names, info, sdk)
    hosts = info.get("url_hosts", {})
    for h in hosts:
        if h.endswith(".supabase.co"): add("info", "Supabase project host: " + h, "Backend is Supabase. Offline scan cannot verify Row Level Security: in the dashboard check that every table has RLS enabled and policies, and that storage buckets are not public by accident.", layer="network", conf="proven")
        if h.endswith(".firebaseio.com"): add("medium", "Firebase Realtime Database host: " + h, "Open database rules (read/write true) are a classic leak. Check rules in the Firebase console.", layer="network", conf="heuristic")
    if info.get("package") and not any("privacy" in str(u).lower() for u in info.get("url_hosts", {})) and False: pass
    return info


# =====================================================================
# v0.2 layers: deep DEX, resources/locales, performance, privacy, network,
# verification, optional adb runtime. Still pure stdlib, offline.
# =====================================================================
import subprocess, shutil, time

def uleb(d, p):
    r = 0; s = 0
    while True:
        b = d[p]; p += 1; r |= (b & 0x7f) << s; s += 7
        if not b & 0x80: return r, p

def dex_deep(d):
    """Parse DEX tables. Returns dict: strings, types, methods[(cls,name)], classes[{name,super,ifaces,methods:set(names)}]."""
    if d[:3] != b"dex": return None
    strs = dex_strings(d)
    tn, to = struct.unpack_from("<II", d, 0x40)
    types = [strs[struct.unpack_from("<I", d, to + 4 * i)[0]] for i in range(tn)]
    mn, mo = struct.unpack_from("<II", d, 0x58)
    methods = []
    for i in range(mn):
        c, pr, nm = struct.unpack_from("<HHI", d, mo + 8 * i)
        methods.append((types[c], strs[nm]))
    fn, fo = struct.unpack_from("<II", d, 0x50)
    fields = []
    for i in range(fn):
        c, _ty, nm = struct.unpack_from("<HHI", d, fo + 8 * i)
        fields.append((types[c], strs[nm]))
    cn, co = struct.unpack_from("<II", d, 0x60)
    classes = []
    for i in range(cn):
        ci, acc, sup, ifo, sf, ann, cdo, sv = struct.unpack_from("<8I", d, co + 32 * i)
        ifaces = []
        if ifo:
            n = struct.unpack_from("<I", d, ifo)[0]
            ifaces = [types[struct.unpack_from("<H", d, ifo + 4 + 2 * k)[0]] for k in range(n)]
        defined = set(); codes = []
        if cdo:
            try:
                p = cdo; sfn, p = uleb(d, p); ifn, p = uleb(d, p); dmn, p = uleb(d, p); vmn, p = uleb(d, p)
                for _ in range(sfn + ifn): _, p = uleb(d, p); _, p = uleb(d, p)
                idx = 0
                for cnt in (dmn, vmn):
                    idx = 0
                    for _ in range(cnt):
                        df, p = uleb(d, p); _, p = uleb(d, p); cdoff, p = uleb(d, p); idx += df
                        defined.add(methods[idx][1])
                        if cdoff: codes.append(cdoff)
            except Exception: pass
        classes.append(dict(name=types[ci], super=(types[sup] if sup != 0xFFFFFFFF else None), ifaces=ifaces, defined=defined, codes=codes))
    return dict(strings=strs, methods=methods, fields=fields, classes=classes, n_methods=mn, raw=d)

INVOKE_OPS = {0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78}
def own_callers(dd, app_pkg, target):
    """Which of YOUR classes contain an invoke instruction whose method index matches target(cls,name)?
    Scans 16-bit code units of your own classes only (opcode in invoke family followed by the method index).
    Can over-match (data bytes that look like an invoke) but a miss is strong evidence the call is not in your package."""
    d = dd["raw"]; ids = {i for i, (c, m) in enumerate(dd["methods"]) if target(c, m)}
    hits = []
    if not ids: return hits
    for cl in dd["classes"]:
        if is_lib(pkg_of(cl["name"]), app_pkg): continue
        for co in cl["codes"]:
            try:
                size = struct.unpack_from("<I", d, co + 12)[0]
                units = struct.unpack_from("<%dH" % size, d, co + 16)
            except Exception: continue
            for k in range(size - 1):
                if (units[k] & 0xff) in INVOKE_OPS and units[k + 1] in ids:
                    hits.append(cl["name"]); break
            else: continue
            break
    return hits

def pkg_of(desc):
    return desc[1:].rsplit("/", 1)[0].replace("/", ".") if "/" in desc else ""

LIB_PREFIXES = ("android.", "androidx.", "kotlin.", "kotlinx.", "com.google.", "com.squareup.", "okhttp3.", "okio.", "coil.", "coil3.",
    "io.ktor.", "io.github.jan.", "org.jetbrains.", "org.intellij.", "com.facebook.", "io.sentry.", "com.bumptech.", "org.slf4j.", "javax.", "java.", "dalvik.", "j$.", "org.chromium.", "com.airbnb.", "retrofit2.", "dagger.", "io.reactivex.")
def is_lib(pkgname, app_pkg):
    if app_pkg and (pkgname == app_pkg or pkgname.startswith(app_pkg + ".")): return False
    return True

SDKS = [ # (package prefix, label, privacy/store note)
 ("com.google.android.gms.ads", "Google Mobile Ads (AdMob)", "Needs AD_ID permission declared (targetSdk 33+), Play Data safety (advertising ID, device IDs), consent (UMP) for EEA/UK. Uses WebView internally."),
 ("com.google.firebase.analytics", "Firebase Analytics", "Collects app instance IDs and events: declare in Data safety / privacy policy."),
 ("com.google.firebase.crashlytics", "Firebase Crashlytics", "Collects crash logs + device info: declare in Data safety."),
 ("com.google.firebase.messaging", "Firebase Cloud Messaging", "Push tokens are personal identifiers: declare in privacy policy."),
 ("com.google.android.gms.measurement", "Google Analytics for Firebase", "Same as Firebase Analytics."),
 ("com.facebook.", "Facebook SDK", "Heavy data collection; Data safety + consent."),
 ("com.appsflyer", "AppsFlyer", "Attribution SDK: advertising ID use must be declared."),
 ("com.adjust.", "Adjust", "Attribution SDK."), ("io.sentry", "Sentry", "Sends crash/device data to a third party."),
 ("com.onesignal", "OneSignal", "Push + user tracking."), ("com.mixpanel", "Mixpanel", "Analytics."), ("com.amplitude", "Amplitude", "Analytics."),
 ("com.unity3d.ads", "Unity Ads", "Ad SDK."), ("com.applovin", "AppLovin", "Ad SDK."), ("com.google.android.play.core", "Play Core (deprecated)", "play-core is deprecated and blocked for targetSdk 34+ in some versions; migrate to split Play libraries."),
 ("io.github.jan.supabase", "supabase-kt", "Backend client: RLS on every table is YOUR responsibility (cannot be checked offline)."),
 ("com.squareup.okhttp3", "OkHttp", ""), ("okhttp3.", "OkHttp", ""),
]

def scan_dex_layer(z, names, info, app_pkg, perms, sdk, app_attrs):
    dexes = []
    for n in names:
        if re.match(r"classes\d*\.dex$", n):
            try:
                dd = dex_deep(z.read(n))
                if dd: dexes.append((n, dd))
            except Exception as e:
                add("info", "Deep DEX parse failed for " + n, str(e), layer="code")
    if not dexes: return None
    refs = collections.defaultdict(set)      # (class, method) -> dex names
    classes = []
    tot_m = 0
    for n, dd in dexes:
        tot_m += dd["n_methods"]
        for c, m in dd["methods"]: refs[(c, m)].add(n)
        classes += dd["classes"]
        if dd["n_methods"] > 65536: add("high", "%s has %d methods (>65,536)" % (n, dd["n_methods"]), "Over the dex method limit; builds normally split, so this means a broken build.", layer="performance")
    info["dex_methods_total"] = tot_m; info["dex_classes_total"] = len(classes)
    if tot_m > 100000: add("low", "Large method count (%d)" % tot_m, "Big dex means slower cold start and larger APK. R8 shrinking removes unused library code.", layer="performance", conf="proven")
    has = lambda c, m: (c, m) in refs
    own = [c for c in classes if not is_lib(pkg_of(c["name"]), app_pkg)]
    info["own_class_count"] = len(own)
    def where(cl):
        pk = collections.Counter(".".join(pkg_of(c["name"]).split(".")[:4]) for c in cl)
        return ["%s (%d classes)" % (k, v) for k, v in pk.most_common(5)]
    # WebView attribution
    wv_sub = [c for c in classes if c["super"] in ("Landroid/webkit/WebView;",)]
    wvc = [c for c in classes if c["super"] == "Landroid/webkit/WebViewClient;" or c["super"] == "Landroid/webkit/WebChromeClient;"]
    own_wv = [c for c in wv_sub + wvc if not is_lib(pkg_of(c["name"]), app_pkg)]
    lib_wv = [c for c in wv_sub + wvc if is_lib(pkg_of(c["name"]), app_pkg)]
    info["webview_users"] = {"own": len(own_wv), "library": len(lib_wv)}
    if own_wv: add("medium", "Your own code defines WebView classes", "Own classes extend WebView/WebViewClient: %s. Review URL loading, JS bridges and SSL handling." % ", ".join(c["name"] for c in own_wv[:4]), layer="security", conf="proven")
    if lib_wv: add("info", "WebView is used by library code only", "WebView subclasses are defined in third-party packages, not in your package: %s. So WebView hint strings most likely belong to those libraries, not to you." % "; ".join(where(lib_wv)), layer="security", conf="proven")
    for c in classes:
        if "onReceivedSslError" in c["defined"] and c["super"] == "Landroid/webkit/WebViewClient;":
            lib = is_lib(pkg_of(c["name"]), app_pkg)
            add("low" if lib else "high", "onReceivedSslError overridden in %s class %s" % ("library" if lib else "YOUR", c["name"]), "Overriding it and calling handler.proceed() silently accepts invalid certificates. Open the method and read it." if not lib else "Library WebViewClient overrides SSL error handling; normally it cancels. Low risk.", layer="security", conf="proven")
    for t, label in (("Ljavax/net/ssl/X509TrustManager;", "X509TrustManager"), ("Ljavax/net/ssl/HostnameVerifier;", "HostnameVerifier")):
        impl = [c for c in classes if t in c["ifaces"]]
        o = [c for c in impl if not is_lib(pkg_of(c["name"]), app_pkg)]
        if o: add("high", "Your code implements %s" % label, "Custom %s implementations are the usual way apps accidentally trust every certificate. Check that checkServerTrusted/verify do real validation: %s" % (label, ", ".join(c["name"] for c in o[:4])), layer="security", conf="proven")
        elif impl: add("info", "%s implemented by libraries (%d classes)" % (label, len(impl)), "Normal for OkHttp/Conscrypt/Play services: %s" % "; ".join(where(impl)), layer="security", conf="proven")
    # dangerous API references
    def ref(c, m, sev, title, why, layer="security", conf="referenced"):
        if has(c, m):
            hits = []
            for _, dd in dexes: hits += own_callers(dd, app_pkg, lambda cc, mm: cc == c and mm == m)
            if hits:
                add(sev, title + " [CALLED FROM YOUR CODE]", why + " Invoke found in your own class(es): %s." % ", ".join(sorted(set(hits))[:4]), layer=layer, conf="referenced+own-caller")
            else:
                lsev = "info" if sev in ("low", "info") else "low"
                add(lsev, title + " [library only]", why + " Referenced in %s but no call found in your package (%d own classes scanned), so it most likely comes from a third-party library. Low priority." % (",".join(sorted(refs[(c, m)])), len(own)), layer=layer, conf="referenced")
    ref("Landroid/webkit/WebSettings;", "setAllowUniversalAccessFromFileURLs", "medium", "Call to WebSettings.setAllowUniversalAccessFromFileURLs", "A method reference exists, so some code can call it (unlike a plain string).")
    ref("Landroid/webkit/WebSettings;", "setAllowFileAccessFromFileURLs", "medium", "Call to WebSettings.setAllowFileAccessFromFileURLs", "File URLs could read other local files.")
    ref("Landroid/webkit/WebView;", "addJavascriptInterface", "medium", "Call to WebView.addJavascriptInterface", "JS bridge exposed to page content.")
    ref("Ljava/lang/Runtime;", "exec", "medium", "Runtime.exec used", "Spawns shell commands; check no user input reaches it.")
    ref("Ldalvik/system/DexClassLoader;", "<init>", "medium", "DexClassLoader used (dynamic code loading)", "Loading code at runtime bypasses store review and static scans.")
    ref("Ljava/util/Random;", "<init>", "low", "java.util.Random used", "Not cryptographically secure. Fine for UI/jitter, wrong for tokens/passwords.", conf="referenced")
    ref("Landroid/webkit/CookieManager;", "setAcceptThirdPartyCookies", "low", "Third-party cookie setting touched", "Check it is not set to true for untrusted content.")
    ref("Landroid/os/Environment;", "getExternalStorageDirectory", "medium", "Environment.getExternalStorageDirectory used", "Deprecated; shared storage is readable by other apps and blocked by scoped storage on Android 10+.")
    ref("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", "low", "SQLiteDatabase.rawQuery used", "Raw SQL with string concatenation is injectable; check parameters use ? placeholders.")
    ref("Landroid/app/AlarmManager;", "setExact", "low", "Exact alarms used", "Needs SCHEDULE_EXACT_ALARM / USE_EXACT_ALARM on Android 12+; Play restricts these.")
    ref("Landroid/telephony/TelephonyManager;", "getDeviceId", "high", "TelephonyManager.getDeviceId (IMEI) referenced", "Hardware IDs are banned for ads/analytics by Play policy and fail on Android 10+.", layer="privacy")
    ref("Landroid/telephony/TelephonyManager;", "getSubscriberId", "high", "TelephonyManager.getSubscriberId (IMSI) referenced", "The subscriber identity is a persistent personal identifier; banned for ads/analytics by Play policy and fails on Android 10+ without privileged permission.", layer="privacy")
    ref("Landroid/telephony/TelephonyManager;", "getImei", "high", "TelephonyManager.getImei (IMEI) referenced", "Hardware IDs are banned for ads/analytics by Play policy and fail on Android 10+.", layer="privacy")
    ref("Landroid/telephony/TelephonyManager;", "getMeid", "high", "TelephonyManager.getMeid (MEID) referenced", "Hardware IDs are banned for ads/analytics by Play policy and fail on Android 10+.", layer="privacy")
    ref("Landroid/os/Build;", "getSerial", "high", "Build.getSerial referenced", "The hardware serial is a persistent device identifier; restricted since Android 10 and banned for ads/analytics.", layer="privacy")
    ref("Landroid/webkit/WebView;", "setWebContentsDebuggingEnabled", "medium", "Call to WebView.setWebContentsDebuggingEnabled", "If called with true in a release build, anyone with USB debugging can inspect the WebView's pages, storage and JavaScript. Only enable it in debug builds (BuildConfig.DEBUG).")
    ref("Ljava/security/SecureRandom;", "setSeed", "medium", "SecureRandom.setSeed called", "Seeding SecureRandom yourself can weaken it if the seed is predictable; the OS default seeding is almost always better. Check what the seed is.")
    ref("Landroid/hardware/fingerprint/FingerprintManager;", "authenticate", "low", "Deprecated FingerprintManager used", "FingerprintManager was deprecated in API 28; use BiometricPrompt, which also covers face and iris.", layer="code")
    ref("Landroid/os/Environment;", "getExternalStoragePublicDirectory", "medium", "Environment.getExternalStoragePublicDirectory used", "Deprecated; shared-storage paths are scoped on Android 10+. Use MediaStore or the Storage Access Framework.")
    # field references (v0.4): constants the code touches, caller unknown
    fieldrefs = set()
    for _, dd in dexes: fieldrefs.update(dd.get("fields", []))
    def fieldref(cls, name, sev, title, why, layer="security"):
        if (cls, name) in fieldrefs:
            add(sev, title, why, layer=layer, conf="referenced")
    fieldref("Landroid/content/Context;", "MODE_WORLD_READABLE", "high", "MODE_WORLD_READABLE field referenced", "World-readable files or prefs let any app on the device read the data. The mode was removed in API 17+ (it throws), so the reference means old code or a library still touches it; find the caller in jadx.")
    fieldref("Landroid/content/Context;", "MODE_WORLD_WRITEABLE", "high", "MODE_WORLD_WRITEABLE field referenced", "World-writable storage lets any app overwrite the data. Same note as MODE_WORLD_READABLE: find the caller in jadx.")
    fieldref("Landroid/os/Build;", "SERIAL", "high", "Build.SERIAL field referenced", "The hardware serial is a persistent device identifier; restricted since Android 10 and banned for ads/analytics.", layer="privacy")
    fieldref("Landroid/provider/Settings$Secure;", "ANDROID_ID", "low", "Settings.Secure.ANDROID_ID field referenced", "ANDROID_ID is scoped per app signing key since Android 8, so it is less sensitive than IMEI, but it is still a device identifier to disclose in your privacy policy.", layer="privacy")
    ref("Landroid/provider/Settings$Secure;", "getString", "low", "Settings.Secure.getString referenced", "Often used for ANDROID_ID; that is a device identifier needing disclosure.", layer="privacy")
    ref("Landroid/content/ClipboardManager;", "getPrimaryClip", "low", "Clipboard read", "Android 12+ shows a toast when apps read the clipboard; users notice.", layer="privacy")
    ref("Landroid/util/Log;", "d", "info", "android.util.Log.d used", "Debug logs can leak data in logcat of debuggable/rooted devices; ensure no tokens/PII are logged.", layer="code")
    # crypto/hash strings (inside dex strings)
    allstr = set()
    for _, dd in dexes: allstr.update(dd["strings"])
    for pat, sev, why in (("AES/ECB", "high", "ECB mode leaks patterns; use AES/GCM."), ("DES/", "high", "DES is broken."), ("RC4", "high", "RC4 is broken."),
                         ("AES", "info", "Bare 'AES' transformation: Cipher.getInstance(\"AES\") defaults to ECB mode, which leaks plaintext patterns; use AES/GCM/NoPadding. (KeyGenerator.getInstance(\"AES\") is fine — check the call site.)"),
                         ("DES", "high", "DES is broken."),
                         ("RSA", "info", "Bare 'RSA' transformation: Cipher.getInstance(\"RSA\") defaults to ECB/PKCS1Padding; use RSA/ECB/OAEPWithSHA-256AndMGF1Padding or an explicit mode. (KeyPairGenerator.getInstance(\"RSA\") is fine — check the call site.)"),
                         ("MD5", "low", "MD5 is broken for security (fine for cache keys/checksums)."), ("SHA1", "low", "SHA-1 weak for signatures/passwords.")):
        hit = sorted(s for s in allstr if (s.startswith(pat) if pat.endswith("/") else s == pat) and len(s) < 40)
        if hit: add(sev, "Weak crypto string: %s" % pat, "%s Present as a constant somewhere in the APK (library or yours; callers not identified). Strings: %s" % (why, ", ".join(hit[:3])), layer="security", conf="heuristic")
    # javascript: URL strings (v0.4)
    js = sorted(s for s in allstr if s.startswith("javascript:") and len(s.strip()) > len("javascript:") + 3)  # bare prefixes come from libraries; only report strings with a payload
    if js: add("low", "javascript: URL strings in code (%d)" % len(js), "Loading javascript: URLs into a WebView executes script in the page; if any part of the string comes from input, that is script injection. Prefer evaluateJavascript with trusted input.", js[:4], layer="security", conf="heuristic")
    # SDK inventory
    seen = {}
    for c in classes:
        p = pkg_of(c["name"])
        for pre, lab, note in SDKS:
            if p.startswith(pre.rstrip(".")): seen[lab] = note
    info["sdks_detected"] = sorted(seen)
    for lab, note in sorted(seen.items()):
        if note: add("info", "SDK present: " + lab, note, layer="privacy", conf="proven")
    if "Google Mobile Ads (AdMob)" in seen and (sdk.get("target") or 0) >= 33 and "com.google.android.gms.permission.AD_ID" not in perms:
        add("medium", "AdMob present but AD_ID permission not in manifest", "On targetSdk 33+ the advertising ID returns zeros unless com.google.android.gms.permission.AD_ID is declared (the Ads SDK normally merges it in).", layer="privacy", conf="proven")
    # permission <-> API consistency
    P = lambda s: any(p.endswith(s) for p in perms)
    api = {"CAMERA": [("Landroid/hardware/camera2/CameraManager;", "openCamera"), ("Landroidx/camera/", None)],
           "ACCESS_FINE_LOCATION": [("Landroid/location/LocationManager;", "requestLocationUpdates")],
           "RECORD_AUDIO": [("Landroid/media/AudioRecord;", "<init>"), ("Landroid/media/MediaRecorder;", "setAudioSource")],
           "READ_CONTACTS": [("Landroid/provider/ContactsContract$Contacts;", None)]}
    for perm, lst in api.items():
        if P(perm):
            used = False
            for c, m in lst:
                used = used or (any(k[0].startswith(c) for k in refs) if m is None else has(c, m))
            if not used: add("low", "Permission %s declared but no matching API call found" % perm, "Unused sensitive permissions hurt user trust and Play review. It may come from a merged library manifest or be used via a path this scan cannot see.", layer="privacy", conf="heuristic")
    return dict(classes=classes, refs=refs, own=own)

# ---------- resources.arsc locales ----------
def arsc_locales(d):
    try:
        t, hs, size = struct.unpack_from("<HHI", d, 0)
        off = hs; res = {}
        while off + 8 <= len(d):
            ct, chs, csz = struct.unpack_from("<HHI", d, off)
            if csz == 0: break
            if ct == 0x200:
                tstr, _, kstr = struct.unpack_from("<III", d, off + 8 + 4 + 256)
                tnames = _pool(d, off + tstr); keys = _pool(d, off + kstr)
                p = off + chs; end = off + csz
                while p + 8 <= end:
                    tt, th, ts = struct.unpack_from("<HHI", d, p)
                    if ts == 0: break
                    if tt == 0x201:
                        tid = d[p + 8]; ecount, estart = struct.unpack_from("<II", d, p + 12)
                        lang = d[p + 28:p + 30].rstrip(b"\0").decode("ascii", "ignore"); ctry = d[p + 30:p + 32].rstrip(b"\0").decode("ascii", "ignore")
                        loc = lang + ("-" + ctry if ctry else "")
                        tname = tnames[tid - 1] if 0 < tid <= len(tnames) else str(tid)
                        if tname == "string":
                            ents = {}
                            offs = struct.unpack_from("<%dI" % ecount, d, p + th)
                            for i, eo in enumerate(offs):
                                if eo != 0xFFFFFFFF:
                                    ki = struct.unpack_from("<I", d, p + estart + eo + 4)[0]
                                    ents[i] = keys[ki] if ki < len(keys) else "?"
                            res.setdefault(loc, {}).update(ents)
                    p += ts
            off += csz
        return res
    except Exception as e:
        return {"__error__": str(e)}

SKIP_KEY = re.compile(r"^(common_|native_|notifications_|gma_|admob_|google_|firebase_|gcm_|default_web_client_id|project_id|com\.|abc_|m3_|mtrl_|material_|androidx_|common_google|status_bar|appbar_|bottom_sheet|character_counter|clear_text|exo_|fab_|icon_content|password_toggle|search_menu|searchview|summary_collapsed|copy$|copy_toast|call_notification|state_|template_percent|close_drawer|close_sheet|dropdown_menu|in_progress|indeterminate|not_selected|selected|tab|navigation_menu|range_|default_error|default_popup|default_notification|off$|on$|expand_button|not_set|v7_|nav_|snackbar|ime_|permlab|tooltip|time_)", re.I)

def locales_layer(z, names, info):
    if "resources.arsc" not in names: return
    loc = arsc_locales(z.read("resources.arsc"))
    if "__error__" in loc: add("info", "resources.arsc locale parse failed", loc["__error__"], layer="localization"); return
    default = loc.get("", {})
    info["locales"] = {k or "default": len(v) for k, v in loc.items()}
    own = {i: n for i, n in default.items() if not SKIP_KEY.match(n)}
    for lg, ents in sorted(loc.items()):
        if not lg or "-" in lg: continue   # regional variants (en-AU...) fall back to the base language by design
        miss = [own[k] for k in own if k not in ents]
        if len(own) >= 10 and miss and len(miss) / len(own) >= 0.15:
            add("medium" if len(miss) / len(own) > 0.4 else "low", "Locale '%s' is missing %d of %d app strings" % (lg, len(miss), len(own)), "These fall back to the default language, so users of '%s' see mixed text. Keys (up to 8): %s. Some may be library keys or intentionally untranslated." % (lg, ", ".join(miss[:8])), layer="localization", conf="proven")
    if "ar" not in loc and any(x in loc for x in ("", "en")):
        add("info", "No Arabic ('ar') string resources in the APK", "If the app shows Arabic text it comes from code or a server, not Android resources. That is fine, but Android system features (per-app language, RTL previews, store listing language) will not see Arabic support. Verify RTL screens by hand.", layer="localization", conf="proven")
    if len(loc) <= 1 and default: add("info", "Only the default locale has string resources", "If the app has Arabic/English UI it may be hard-coded in code (Compose stringResource missing) instead of resources: not a bug by itself, but hard to translate or audit.", layer="localization", conf="heuristic")

# ---------- performance / size ----------
def png_size(b):
    return struct.unpack(">II", b[16:24]) if b[:8] == b"\x89PNG\r\n\x1a\n" and len(b) > 24 else None
def elf_sections(data):
    if data[:4] != b"\x7fELF" or data[4] != 2: return []
    shoff = struct.unpack_from("<Q", data, 0x28)[0]; shes, shn, shstr = struct.unpack_from("<HHH", data, 0x3a)
    if not shoff or shoff + shes * shn > len(data): return []
    sh = [struct.unpack_from("<IIQQQQ", data, shoff + i * shes) for i in range(shn)]
    base = sh[shstr][4]; out = []
    for s in sh:
        e = data.index(b"\0", base + s[0]); out.append(data[base + s[0]:e].decode("latin1"))
    return out

def perf_layer(z, names, info, sdk):
    zi = {i.filename: i for i in z.infolist()}
    tgt = sdk.get("target") if isinstance(sdk.get("target"), int) else 0
    a = zi.get("resources.arsc")
    if a and a.compress_type != 0 and tgt >= 30:
        add("high", "resources.arsc is compressed", "targetSdk 30+ requires it STORED (uncompressed) and 4-byte aligned, otherwise install fails on Android 11+.", layer="performance", conf="proven")
    comp = collections.Counter()
    for i in z.infolist():
        n = i.filename
        k = "dex" if n.endswith(".dex") else "native libs" if n.startswith("lib/") else "resources.arsc" if n == "resources.arsc" else "assets" if n.startswith("assets/") else "res" if n.startswith("res/") else "META-INF" if n.startswith("META-INF/") else "other"
        comp[k] += i.compress_size
    info["compressed_size_breakdown_KB"] = {k: v // 1024 for k, v in comp.most_common()}
    pngs = []; bigpx = []
    for n in names:
        if n.startswith("res/") and n.endswith(".png"):
            sz = png_size(z.read(n))
            if sz:
                pngs.append((n, zi[n].file_size))
                if max(sz) > 1500 and zi[n].file_size > 150000: bigpx.append("%s %dx%d %d KB" % (n, sz[0], sz[1], zi[n].file_size // 1024))
    if bigpx: add("low", "Oversized PNG resources", "Large bitmaps decode to big memory (w*h*4 bytes) and slow screens/OOM on low-RAM phones. Convert to WebP or downscale. " , bigpx, layer="performance", conf="proven")
    tp = sum(s for _, s in pngs)
    if tp > 1_000_000: add("low", "%.1f MB of PNGs in res/" % (tp / 1e6), "WebP/AVIF vector drawables are usually 25-60% smaller.", layer="performance", conf="proven")
    abis = {n.split("/")[1] for n in names if n.startswith("lib/") and n.endswith(".so")}
    if {"x86", "x86_64"} & abis and {"arm64-v8a"} & abis:
        sz = sum(zi[n].compress_size for n in names if n.startswith(("lib/x86/", "lib/x86_64/")))
        add("info", "x86/x86_64 native libs included (%d KB)" % (sz // 1024), "Only emulators and few tablets use them. Fine for testing; for a sideload/APKPure build you can drop them to shrink the APK (Play AAB splits them automatically).", layer="performance", conf="proven")
    unstripped = []
    for n in names:
        if n.startswith("lib/") and n.endswith(".so") and zi[n].file_size < 60_000_000:
            secs = elf_sections(z.read(n))
            if any(s in (".symtab", ".debug_info", ".debug_str") for s in secs): unstripped.append(n)
    if unstripped: add("medium", "Native libs contain debug symbols", "Unstripped .so files are bigger and make reverse engineering trivial.", unstripped, layer="performance", conf="proven")
    for n in names:
        if re.search(r"\.(mp4|mov|wav|mp3|ogg|m4a)$", n) and zi[n].file_size > 1_000_000:
            add("low", "Large media bundled: %s (%.1f MB)" % (n, zi[n].file_size / 1e6), "Bundling big media inflates install size; stream or use Play Asset Delivery.", layer="performance", conf="proven")
    bad = [n for n in names if ".." in n.split("/") or n.startswith("/")]
    if bad: add("high", "Zip entries with path traversal names", "Entries like ../x are a known attack/bug pattern (Zip Slip).", bad, layer="security", conf="proven")
    fn = [n for n in names if n.endswith(".kotlin_module") or n.endswith(".kotlin_builtins")]
    if len(fn) > 200: add("info", "%d Kotlin metadata files in APK" % len(fn), "R8/minify strips most of these; tiny size win.", layer="performance", conf="proven")
    # library versions
    vers = {}
    for n in names:
        m = re.match(r"META-INF/(.+)\.version$", n)
        if m:
            try: vers[m.group(1)] = z.read(n).decode().strip()[:20]
            except Exception: pass
    info["library_versions_found"] = len(vers)
    pre = ["%s %s" % (k, v) for k, v in vers.items() if re.match(r"^\d", v) and re.search(r"(?i)(alpha|beta|rc|snapshot|dev)", v)]
    if pre: add("low", "Pre-release libraries in a release build (%d)" % len(pre), "Alpha/beta/RC libraries can have unfixed bugs and may change behaviour; pin stable versions for 1.0.", pre, layer="code", conf="proven")
    for k, v in vers.items():
        if k.startswith("com.squareup.okhttp3_okhttp") and re.match(r"^(2|3)\.", v): add("medium", "Old OkHttp %s" % v, "OkHttp 3.x is end-of-life; has known TLS issues. Upgrade to 4.x/5.x.", layer="security", conf="proven")
        if k.startswith("com.google.android.play_core"): add("medium", "play-core library present (%s)" % v, "The old monolithic play-core is deprecated and breaks Play uploads for targetSdk 34+ in some setups.", layer="store-policy", conf="proven")

# ---------- manifest extras ----------
def manifest_layer(man, info, sdk, perms):
    tgt = sdk.get("target") if isinstance(sdk.get("target"), int) else 0
    root = man[0][1]; app = next((a for t, a, _ in man if t == "application"), {})
    if root.get("sharedUserId"): add("high", "sharedUserId used", "Deprecated; couples this app's UID with others and blocks updates if the signature changes.", layer="manifest", conf="proven")
    if app.get("requestLegacyExternalStorage") is True: add("medium", "requestLegacyExternalStorage=true", "Ignored on targetSdk 30+ and flagged by Play as legacy storage.", layer="store-policy", conf="proven")
    if app.get("usesCleartextTraffic") is False and not any(a.get("scheme") == "http" for t, a, _ in man if t == "data"): pass
    if app.get("largeHeap") is True: add("low", "largeHeap=true", "Hides memory leaks and gets your process killed first in the background.", layer="performance", conf="proven")
    if app.get("hardwareAccelerated") is False: add("medium", "hardwareAccelerated=false", "Compose and most UI need GPU rendering; scrolling will be slow.", layer="performance", conf="proven")
    if "allowBackup" in app:
        info["backup"] = {"allowBackup": app["allowBackup"], "fullBackupContent": app.get("fullBackupContent"), "dataExtractionRules": app.get("dataExtractionRules")}
    else:
        add("medium", "allowBackup not declared (defaults to true)", "App data (tokens, databases) can be copied with adb backup / cloud backup. Set android:allowBackup=\"false\" or define dataExtractionRules.", layer="security", conf="proven")
    if app.get("allowBackup") is True and not (app.get("fullBackupContent") or app.get("dataExtractionRules")):
        add("medium", "allowBackup=true without backup rules", "Whole app data folder (including auth tokens) is backed up. Add rules or disable.", layer="security", conf="proven")
    for i, (t, a, dpt) in enumerate(man):
        if t in ("activity", "activity-alias"):
            if a.get("taskAffinity") not in (None, "") and a.get("exported") is not False:
                add("low", "Custom taskAffinity on %s" % a.get("name"), "Non-default affinity can enable task hijacking (StrandHogg). Prefer empty affinity.", layer="security", conf="proven")
            if a.get("launchMode") in ("singleInstance",): add("low", "singleInstance launchMode on %s" % a.get("name"), "Odd back-stack behaviour and hijack surface.", layer="security", conf="proven")
            if a.get("screenOrientation") in ("portrait", "sensorPortrait", "reversePortrait", "userPortrait") and tgt >= 35:
                add("info", "%s locks orientation to portrait" % a.get("name"), "On Android 16+ large screens (tablets/foldables) apps targeting 36 ignore orientation locks; layout must adapt. Play large-screen quality checks.", layer="store-policy", conf="proven")
        if t == "service" and not str(a.get("name","")).startswith(("androidx.", "com.google.", "com.android.")) and "foregroundServiceType" not in a and any(p.endswith("FOREGROUND_SERVICE") for p in perms) and tgt >= 34:
            add("medium", "Service %s may need foregroundServiceType" % a.get("name"), "On targetSdk 34+ a foreground service without a declared type crashes at start (MissingForegroundServiceTypeException). Only matters if it actually calls startForeground.", layer="runtime-risk", conf="heuristic")
        if t == "receiver" and a.get("exported") is True and not a.get("permission"):
            add("medium", "Exported broadcast receiver %s without permission" % a.get("name"), "Any app can send it broadcasts. Library receivers (Firebase/WorkManager) are normally protected by permissions or ignore data.", layer="security", conf="proven")
        if t == "service" and a.get("permission") == "android.permission.BIND_ACCESSIBILITY_SERVICE":
            add("medium", "Accessibility service declared: %s" % a.get("name"), "An accessibility service can read screen content and user actions. Make sure it is really needed, it is explained to the user, and Play's accessibility declaration requirements are met.", layer="privacy", conf="proven")
    if tgt >= 33 and not any(p.endswith("POST_NOTIFICATIONS") for p in perms) and any("firebase.messaging" in str(a.get("name", "")) or "Notification" in str(a.get("name", "")) for t, a, _ in man if t in ("service", "receiver")):
        add("low", "Notification components present but POST_NOTIFICATIONS not declared", "On Android 13+ notifications are silently dropped without the runtime permission. Check it is declared and requested.", layer="runtime-risk", conf="heuristic")
    if sdk.get("max") is not None:
        add("medium", "maxSdkVersion %d is set" % sdk["max"], "maxSdkVersion is deprecated: the app will not be offered updates on newer Android, and Play may hide it. Remove it unless there is a specific compatibility reason.", layer="store-policy", conf="proven")
    for t, a, _ in man:
        if t == "uses-feature":
            nm = a.get("name", "")
            if a.get("required") is False: continue
            if nm == "android.hardware.telephony":
                add("medium", "Required feature: telephony", "android.hardware.telephony with required=true hides the app from Wi-Fi-only tablets and Chromebooks on Play. Set required=\"false\" and check at runtime if the app works without calls/SMS.", layer="store-policy", conf="proven")
            elif nm == "android.hardware.camera":
                add("low", "Required feature: android.hardware.camera", "Requires a rear camera; devices with only a front camera (some tablets/Chromebooks) cannot install it. Use android.hardware.camera.any or required=\"false\" with a runtime check.", layer="store-policy", conf="proven")
            elif nm == "android.hardware.location.gps":
                add("low", "Required feature: GPS", "Requires GPS hardware; Wi-Fi-only tablets are excluded. Set required=\"false\" if network location is enough.", layer="store-policy", conf="proven")
        if t == "compatible-screens":
            add("medium", "compatible-screens restricts installable devices", "Only the listed screen sizes/densities can install the app; every other phone, tablet and foldable is hidden from it on Play. Prefer supports-screens (or nothing) instead.", layer="store-policy", conf="proven")
    if any(p.endswith("ACCESS_BACKGROUND_LOCATION") for p in perms):
        has_loc = False
        for t, a, _ in man:
            if t == "service":
                fst = a.get("foregroundServiceType")
                if isinstance(fst, int) and fst & 8: has_loc = True
                elif isinstance(fst, str) and "location" in fst: has_loc = True
        if not has_loc:
            add("medium", "ACCESS_BACKGROUND_LOCATION without a location foreground service", "On Android 10+ background location only works from a foreground service with foregroundServiceType=\"location\"; without one the permission is granted but location updates stop in the background.", layer="runtime-risk", conf="heuristic")
    if tgt >= 31 and not any(t == "queries" for t, _, _ in man): pass
    if tgt >= 34:
        for p in perms:
            if p.endswith("QUERY_ALL_PACKAGES"): add("high", "QUERY_ALL_PACKAGES", "Play only allows it for specific app types; needs declaration form.", layer="store-policy", conf="proven")
    locs = [a for t, a, _ in man if t == "supports-screens"]


# =====================================================================
# v0.3: Arabic/RTL text, font glyph coverage, custom-scheme callbacks.
# Pure stdlib, offline. All findings are heuristic or proven-from-file only.
# =====================================================================
def ttf_cmap(d):
    """Set of code points a TrueType font maps (cmap formats 4 and 12)."""
    n = struct.unpack(">H", d[4:6])[0]; tab = {}
    for i in range(n):
        tag, _, o, _l = struct.unpack(">4sIII", d[12 + 16 * i:28 + 16 * i]); tab[tag] = o
    o = tab[b"cmap"]; nt = struct.unpack(">H", d[o + 2:o + 4])[0]; cps = set()
    for i in range(nt):
        _pid, _eid, so = struct.unpack(">HHI", d[o + 4 + 8 * i:o + 12 + 8 * i]); s0 = o + so
        fmt = struct.unpack(">H", d[s0:s0 + 2])[0]
        if fmt == 4:
            sc = struct.unpack(">H", d[s0 + 6:s0 + 8])[0] // 2; e = s0 + 14
            ends = struct.unpack(">%dH" % sc, d[e:e + 2 * sc]); st = struct.unpack(">%dH" % sc, d[e + 2 * sc + 2:e + 4 * sc + 2])
            for a, b in zip(st, ends):
                if b < 0xFFFF: cps.update(range(a, b + 1))
        elif fmt == 12:
            ng = struct.unpack(">I", d[s0 + 12:s0 + 16])[0]
            for g in range(ng):
                a, b, _ = struct.unpack(">III", d[s0 + 16 + 12 * g:s0 + 28 + 12 * g]); cps.update(range(a, b + 1))
    return cps

AR = re.compile("[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]")
EMOJI = re.compile("[\u2600-\u27BF\U0001F000-\U0001FAFF\u2B50\u2B55\u2764]")

def rtl_layer(z, names, info, man):
    # 1) custom-scheme deep links (callback interception)
    if man:
        inq = False
        for t, a, dpt in man:
            if t == "queries": inq = True
            if t == "application": inq = False
            if t == "activity" or t == "activity-alias": cur = a.get("name")
            if t == "data" and not inq and a.get("scheme") and a.get("scheme") not in ("http", "https"):
                if not a.get("host") and not a.get("path") and not a.get("pathPrefix"):
                    add("low", "Custom scheme '%s://' accepts ANY link with no host/path" % a.get("scheme"), "Any app or web page can open the app with arbitrary data on this scheme, and any other installed app can register the same scheme. Make sure every parameter is validated and that nothing sensitive is done from such a link without user action.", [str(a)], layer="security", conf="proven")
                elif a.get("host") == "auth":
                    add("low", "OAuth callback uses a custom scheme (%s://%s%s)" % (a.get("scheme"), a.get("host"), a.get("path") or ""), "Another installed app can register the same scheme and see the callback. PKCE makes a stolen code useless without the verifier, so confirm PKCE (S256) is really used and the state value is checked. Android App Links (https, verified) are the safer option.", layer="security", conf="heuristic")
        al = [a for t, a, _ in man if t == "activity-alias" and a.get("exported") is True]
        if len(al) > 3:
            add("info", "%d exported activity-aliases" % len(al), "Each alias is a separate launch entry; only one should be enabled at a time. Confirm disabled ones really stay disabled after an app update (the enabled state is kept by the system across updates).", layer="manifest", conf="proven")
    # 2) font coverage
    fonts = [n for n in names if n.lower().endswith((".ttf", ".otf"))]
    res = []
    for n in fonts:
        try: cps = ttf_cmap(z.read(n))
        except Exception: continue
        ar = sum(1 for c in cps if 0x600 <= c <= 0x6FF)
        if ar < 50: continue  # not an Arabic font
        miss = []
        if not all(c in cps for c in range(0x660, 0x66A)): miss.append("Arabic-Indic digits \u0660-\u0669")
        if not all(c in cps for c in range(0x6F0, 0x6FA)): miss.append("Persian digits")
        if 0x200D not in cps: miss.append("ZWJ U+200D")
        if 0xA0 not in cps: miss.append("NBSP")
        if 0x61F not in cps: miss.append("Arabic question mark")
        if 0x60C not in cps: miss.append("Arabic comma")
        emo = sum(1 for c in cps if c >= 0x1F300)
        res.append((n, ar, miss, emo))
    if res:
        info["arabic_fonts"] = {n: {"arabic_glyphs": ar, "emoji_glyphs": emo} for n, ar, m, emo in res}
        bad = [(n, m) for n, ar, m, emo in res if m]
        if bad:
            add("low", "Arabic font(s) lack some glyphs", "Missing glyphs fall back to a system font (different weight/size, can shift baseline and line height). Fonts: " + "; ".join("%s lacks %s" % (n, ", ".join(m)) for n, m in bad[:4]), layer="localization", conf="proven")
        if all(emo == 0 for *_x, emo in res):
            add("info", "Bundled Arabic fonts contain no emoji glyphs", "Emoji rely on the system emoji font. In strings that mix emoji and Arabic, check the line height, baseline and alignment on real devices (the emoji-in-Arabic alignment bug class). Cannot be proven statically.", layer="localization", conf="heuristic")
    # 3) hard-coded Arabic strings in code (dex string pools)
    ar_strs = []
    for n in names:
        if re.match(r"classes\d*\.dex$", n):
            try: ar_strs += [x for x in dex_strings(z.read(n)) if AR.search(x)]
            except Exception: pass
    def _real(x):
        if len(x) > 300 or re.search(r"[\\\[\]\(\)\{\}\|\^$]{3,}", x): return False
        L = sum(1 for c in x if "\u0621" <= c <= "\u064A")
        return L >= 3 and sum(1 for c in x if c.isprintable() and (c.isalnum() or c in " .,:!?-_/'\u060C\u061F\u0640")) >= 0.7 * len(x)
    ar_strs = [x for x in dict.fromkeys(ar_strs) if _real(x)]
    info["hardcoded_arabic_strings"] = len(ar_strs)
    if ar_strs and man:
        app = next((a for t, a, _ in man if t == "application"), {})
        if app.get("supportsRtl") is False:
            add("medium", "supportsRtl=false but the app contains Arabic strings", "With RTL support off, Arabic layouts will not mirror: drawers, back arrows and start/end alignment render left-to-right on an Arabic device. Set android:supportsRtl=\"true\" and use start/end attributes.", layer="localization", conf="proven")
        elif "supportsRtl" not in app:
            add("low", "supportsRtl not declared but the app contains Arabic strings", "The default is true, so layouts probably mirror, but declaring android:supportsRtl=\"true\" makes the intent explicit and keeps lint from flagging it.", layer="localization", conf="heuristic")
    if ar_strs:
        pres = [x for x in ar_strs if re.search("[\uFB50-\uFDFF\uFE70-\uFEFF]", x)]
        if pres: add("medium", "Arabic text stored as presentation-form glyphs (%d strings)" % len(pres), "Pre-shaped Arabic (U+FB50-FEFF) does not reshape, breaks search/copy and can render disconnected or reversed. Store plain Arabic letters and let the text engine shape them.", [x[:60] for x in pres], layer="localization", conf="proven")
        lead = [x for x in ar_strs if EMOJI.match(x.lstrip()) and AR.search(x)]
        if lead: add("low", "Strings that START with an emoji followed by Arabic (%d)" % len(lead), "Emoji are bidi-neutral, so paragraph direction/alignment can depend on the first strong character and the text widget; check each on a device in Arabic and English locales. Known bug class in this app (leading-emoji alignment).", [x[:50] for x in lead], layer="localization", conf="heuristic")
        mixed = [x for x in ar_strs if re.search("[A-Za-z]{3,}", x) and AR.search(x) and "%" in x]
        if mixed: add("low", "Format strings mixing Arabic and Latin placeholders (%d)" % len(mixed), "Placeholders like %s/%d inside Arabic text can display in the wrong order when the inserted value is Latin or a number. Test with English names and digits.", [x[:60] for x in mixed], layer="localization", conf="heuristic")
        sp = [x for x in ar_strs if x != x.strip() or "  " in x]
        if sp: add("info", "Arabic strings with leading/trailing or double spaces (%d)" % len(sp), "Usually harmless in concatenation; visible as stray gaps in labels.", [repr(x[:40]) for x in sp], layer="localization", conf="proven")
        if len(ar_strs) > 40: add("info", "%d user-facing Arabic strings are hard-coded in code" % len(ar_strs), "Not in resources, so they cannot be translated or fixed without a rebuild, and the locale table (strings.xml) cannot cover them. Fine for an Arabic-first app, but English users see Arabic unless code branches on locale.", layer="localization", conf="heuristic")

# ---------- v0.4: network security config ----------
def network_config_layer(z, names, info):
    """Parse res/xml/*.xml files that are a network-security-config and flag
    cleartext allowances, user-CA trust and leftover debug overrides."""
    for n in names:
        if not (n.startswith("res/") and n.endswith(".xml")): continue
        try: items = parse_axml(z.read(n))
        except Exception: continue
        if not items or items[0][0] != "network-security-config": continue
        info["network_security_config"] = n
        for t, a, _ in items:
            if t in ("base-config", "domain-config") and a.get("cleartextTrafficPermitted") is True:
                add("high", "Network security config allows cleartext traffic (%s)" % t, "cleartextTrafficPermitted=true in %s: HTTP traffic for those domains can be read and modified on the network. Remove it or scope it to a single debug domain." % n, layer="security", conf="proven")
            if t == "certificates" and a.get("src") == "user":
                add("medium", "Network security config trusts user-installed CAs", "certificates src=\"user\" in %s: anyone who installs a CA on the device (or a device owner/MDM) can decrypt the app's TLS traffic. Remove it unless the app genuinely needs user CAs." % n, layer="security", conf="proven")
            if t == "debug-overrides":
                add("low", "Network security config contains debug-overrides", "debug-overrides only apply to debuggable builds, so this is harmless in release — but it signals debug config left in the shipped file. Keep it out of release builds.", layer="security", conf="proven")

# ---------- verification ----------
ATTR_IDS = {"allowBackup": 0x01010280, "debuggable": 0x0101000f, "usesCleartextTraffic": 0x010104ec, "testOnly": 0x01010272}
def attrs_by_resid(d, tagname="application"):
    """Independent parser: read attributes by resource id only, ignoring attribute-name strings."""
    off = 8; strings = []; resmap = []; out = {}
    while off + 8 <= len(d):
        t, hs, size = struct.unpack_from("<HHI", d, off)
        if size == 0: break
        if t == 1: strings = _pool(d, off)
        elif t == 0x180: resmap = struct.unpack_from("<%dI" % ((size - 8) // 4), d, off + 8)
        elif t == 0x102:
            name = struct.unpack_from("<i", d, off + 20)[0]
            if 0 <= name < len(strings) and strings[name] == tagname:
                astart, asize, cnt = struct.unpack_from("<HHH", d, off + 24)
                ap = off + 16 + astart
                for i in range(cnt):
                    ans, an, raw, vs, r0, dt, data = struct.unpack_from("<iiiHBBI", d, ap + i * 20)
                    if an < len(resmap): out[resmap[an]] = (dt, data)
                return out
        off += size
    return out

def verify_layer(z, apk_path, info, man, app):
    chk = []
    try:
        ind = attrs_by_resid(z.read("AndroidManifest.xml"))
        for nm, rid in ATTR_IDS.items():
            mine = app.get(nm)
            if rid in ind:
                dt, data = ind[rid]
                other = (data != 0) if dt == 0x12 else None
                if other is not None and mine is not None and bool(mine) != other:
                    add("high", "PARSER DISAGREEMENT on %s" % nm, "Two independent manifest readers gave different values (%r vs %r). Do not trust either until checked with aapt." % (mine, other), layer="verification", conf="proven")
                chk.append("%s: parser A=%r, parser B=%r" % (nm, mine, other))
            else:
                chk.append("%s: not set in manifest (platform default applies)" % nm)
    except Exception as e: chk.append("second parser failed: %s" % e)
    for tool in ("aapt2", "aapt"):
        exe = shutil.which(tool)
        if exe:
            try:
                cmd = [exe, "dump", "xmltree", "--file", "AndroidManifest.xml", apk_path] if tool == "aapt2" else [exe, "dump", "xmltree", apk_path, "AndroidManifest.xml"]
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
                m = re.search(r"allowBackup[^\n]*=\(type 0x12\)(0x\w+)", out)
                chk.append("%s cross-check: allowBackup=%s" % (tool, m.group(1) if m else "absent"))
                if m and app.get("allowBackup") is not None and (m.group(1) != "0x0") != bool(app.get("allowBackup")):
                    add("high", "PARSER vs %s DISAGREEMENT on allowBackup" % tool, "Trust the aapt value; report this as a bug.", layer="verification", conf="proven")
            except Exception as e: chk.append("%s failed: %s" % (tool, e))
            break
    else: chk.append("aapt not installed: only the two built-in readers were compared (install Android build-tools for a third opinion)")
    info["verification"] = chk

VERIFY_HINT = {
 "manifest": "aapt dump xmltree app.apk AndroidManifest.xml | grep -i <attribute>",
 "security": "Open the named class/package in jadx (jadx-gui app.apk) and read the method before believing it",
 "code": "jadx-gui app.apk and search the symbol",
 "performance": "Android Studio > Build > Analyze APK",
 "privacy": "Compare with your Play Console Data safety form and privacy policy",
 "store-policy": "Check the current Play policy page",
 "localization": "Switch device language and walk every screen",
 "runtime-risk": "Test on a real device on Android 13/14/15",
 "network": "Run the app behind mitmproxy / Charles",
}

LEGACY_MAP = [
 (r"(?i)^Plain http|^Local/dev URLs|^Staging|^Hardcoded IP", "network", "heuristic"),
 (r"(?i)^Possible secret|JWT|service_role|anon key|private key", "security", "heuristic"),
 (r"(?i)signature|signing|certificate|debug key|DEBUG key|unsigned|v3", "security", "proven"),
 (r"(?i)^Duplicate files|^Very large asset|^Native libs pass|^32-bit|^Uncompressed|^Native libs not 16|obfuscated|baseline profile|^Native libs but", "performance", "proven"),
 (r"(?i)^Permission:", "privacy", "proven"),
 (r"(?i)^targetSdk|^Version name|^Very low minSdk|^Deep link on plain", "store-policy", "proven"),
 (r"(?i)^Debug tool|^Leftover", "security", "heuristic"),
 (r"(?i)^Exported|^Component with|debuggable|testOnly|^Cleartext|network security config", "security", "proven"),
]

def finalize(findings_list, app_pkg):
    """False-positive control: demote library-only items, de-duplicate, add confidence and verification hint."""
    seen = set(); out = []
    for f in findings_list:
        key = (f["title"], tuple(map(str, f["evidence"])))
        if key in seen: continue
        seen.add(key)
        t = f["title"]
        if f.get("layer") == "manifest":
            for rx, ly, cf in LEGACY_MAP:
                if re.search(rx, t): f["layer"], f["conf"] = ly, cf; break
        f.setdefault("conf", "heuristic")
        f["verify"] = VERIFY_HINT.get(f["layer"], "")
        out.append(f)
    return out

# ---------- optional runtime (adb) ----------
def runtime_layer(apk_path, pkg, serial=None):
    adb = shutil.which("adb")
    res = []
    if not adb:
        return [("info", "Runtime layer skipped: adb not found", "Install platform-tools and connect a phone/emulator, then use --adb. Without it crashes, ANRs, jank and startup time are NOT checked.")]
    base = [adb] + (["-s", serial] if serial else [])
    def run(*a, t=120):
        return subprocess.run(base + list(a), capture_output=True, text=True, timeout=t)
    devs = run("devices").stdout.strip().splitlines()[1:]
    if not any("\tdevice" in l for l in devs):
        return [("info", "Runtime layer skipped: no device", "adb found but no authorized device/emulator is attached.")]
    r = run("install", "-r", "-t", apk_path)
    if "Success" not in r.stdout:
        return [("high", "APK failed to install on device", (r.stdout + r.stderr).strip()[-300:])]
    run("logcat", "-c")
    st = run("shell", "am", "start", "-W", "-n", pkg + "/.MainActivity")
    m = re.search(r"TotalTime: (\d+)", st.stdout)
    if m:
        ms = int(m.group(1)); res.append(("low" if ms > 2000 else "info", "Cold start %d ms" % ms, "Measured by am start -W on this device. Over 2s feels slow."))
    time.sleep(4)
    mk = run("shell", "monkey", "-p", pkg, "--throttle", "250", "--pct-syskeys", "0", "-s", "42", "400", t=300)
    if "Monkey aborted" in mk.stdout or "CRASH" in mk.stdout: res.append(("high", "Monkey test crashed the app", mk.stdout[-300:]))
    log = run("logcat", "-d", "-v", "brief", t=60).stdout
    for pat, sev, ttl in (("FATAL EXCEPTION", "critical", "Crash (FATAL EXCEPTION) in logcat"), ("ANR in", "high", "ANR (app not responding) in logcat"),
                          ("StrictMode policy violation", "medium", "StrictMode violation"), ("Skipped \\d+ frames", "low", "Dropped frames (jank) warning"),
                          ("Cleartext HTTP traffic .* not permitted", "medium", "Cleartext traffic blocked at runtime"), ("SSLHandshakeException|CertPathValidatorException", "medium", "TLS handshake errors")):
        ls = [l for l in log.splitlines() if re.search(pat, l) and (pkg in l or "AndroidRuntime" in l or "Choreographer" in l or "StrictMode" in l)]
        if ls: res.append((sev, ttl, "Lines (first 3): " + " | ".join(l.strip()[:160] for l in ls[:3])))
    return res

def main():
    ap = argparse.ArgumentParser(description="apkinspect v0.4: offline static APK inspector (heuristic, not proof).")
    ap.add_argument("apk"); ap.add_argument("--json", action="store_true"); ap.add_argument("--min-sev", default="info", choices=list(SEV))
    ap.add_argument("--layer", default=None, help="show only one layer: manifest, security, code, performance, privacy, store-policy, network, localization, runtime-risk, verification, runtime")
    ap.add_argument("--play-target", type=int, default=PLAY_TARGET, help="targetSdk your store requires (default %d)" % PLAY_TARGET)
    ap.add_argument("--adb", action="store_true", help="also run the runtime layer on a connected device/emulator (install, launch, monkey, logcat). UNTESTED in the original dev environment.")
    ap.add_argument("--serial", default=None)
    a = ap.parse_args()
    info = analyze(a.apk, a.play_target)
    if a.adb and info.get("package"):
        for sev, t, w in runtime_layer(a.apk, info["package"], a.serial): add(sev, t, w, layer="runtime", conf="measured")
    else:
        add("info", "Runtime layer not run", "Crashes, ANRs, jank, startup time, memory and real network behaviour are NOT checked in static mode. Use --adb with a connected device or emulator.", layer="runtime", conf="proven")
    fs = finalize(findings, info.get("package"))
    fs = sorted([f for f in fs if SEV[f["severity"]] <= SEV[a.min_sev] and (not a.layer or f["layer"] == a.layer)], key=lambda f: (SEV[f["severity"]], f["layer"]))
    if a.json: print(json.dumps({"tool": "apkinspect 0.4", "info": info, "findings": fs}, indent=1, default=str)); return
    print("=" * 72); print("apkinspect 0.4  |  HEURISTIC STATIC ANALYSIS, NOT PROOF"); print("=" * 72)
    for k, v in info.items():
        if k in ("permissions", "largest_files", "components"): continue
        print("%-22s %s" % (k, v))
    c = collections.Counter(f["severity"] for f in fs); print("\nSummary:", ", ".join("%d %s" % (c[s], s) for s in SEV if c[s]) or "no findings")
    lc = collections.Counter(f["layer"] for f in fs); print("By layer:", ", ".join("%s=%d" % kv for kv in lc.most_common()))
    print("Confidence: proven = read directly from file structure; referenced = a code reference exists, caller unknown; heuristic = pattern only; measured = seen at runtime.")
    for i, f in enumerate(fs, 1):
        print("\n[%d] %s  [%s/%s]  %s" % (i, f["severity"].upper(), f["layer"], f["conf"], f["title"]))
        print("    why: " + f["why"])
        for e in f["evidence"]: print("    - " + str(e))
        if f.get("verify") and SEV[f["severity"]] <= 2: print("    verify: " + f["verify"])
    print("\nCANNOT DETECT (static mode): logic bugs, UI bugs, crashes/ANRs/jank/memory leaks (need --adb or manual testing), server-side flaws (Supabase RLS, Firebase rules, API auth), secrets fetched at runtime or encrypted, who CALLS a flagged API (library vs your code, unless a class is defined in your own package), obfuscated apps (names hidden), native-code bugs, license/legal issues, whether a string is really used, accessibility/UX issues. Use as a checklist; verify every finding before acting.")

if __name__ == "__main__": main()
