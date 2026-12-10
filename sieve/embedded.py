"""What an ESP32 PlatformIO build actually contains, as data: the curated map behind `sieve path` on platformio.ini.

A PlatformIO project pins a platform release and some libraries, not the C code they compile in. OSV has no
PlatformIO ecosystem, so sieve walks a short, hand-checked chain instead:

  espressif32@6.7.0 → framework-arduinoespressif32 3.20016.0 = arduino-esp32 2.0.16 → ESP-IDF 4.4.7 → mbedTLS 2.28.7
  ewpa/LibSSH-ESP32@5.10.0 → libssh 0.11.5

and asks OSV about the upstream release by its tagged commit (`{"commit": sha}`), which works for any repository OSV
has git ranges for. Only the repositories and commits written here are ever sent to OSV, never anything taken from
the scanned project: a project's own git URLs and commits can point at private repositories.

Every row was checked by hand; the date and source are next to it. Anything not in these tables is reported as "not
checked", never as clean.
"""
import re

# ── platform releases ────────────────────────────────────────────────────────
# platformio/platform-espressif32 vX.Y.Z platform.json "packages" (checked 2026-12-10, raw.githubusercontent.com).
# The framework package versions encode the upstream release as 3.MMmmpp.0 (3.20016.0 = 2.0.16, 3.50201.0 = 5.2.1).
PLATFORMS = {
    "espressif32": {
        "6.5.0": {"framework-arduinoespressif32": "3.20014.0", "framework-espidf": "3.50102.0"},
        "6.6.0": {"framework-arduinoespressif32": "3.20014.0", "framework-espidf": "3.50201.0"},
        "6.7.0": {"framework-arduinoespressif32": "3.20016.0", "framework-espidf": "3.50201.0"},
        "6.8.1": {"framework-arduinoespressif32": "3.20017.0", "framework-espidf": "3.50300.0"},
        "6.9.0": {"framework-arduinoespressif32": "3.20017.0", "framework-espidf": "3.50301.0"},
        "6.10.0": {"framework-arduinoespressif32": "3.20017.0", "framework-espidf": "3.50400.0"},
        "6.11.0": {"framework-arduinoespressif32": "3.20017.0", "framework-espidf": "3.50401.0"},
        "6.12.0": {"framework-arduinoespressif32": "3.20017.0", "framework-espidf": "3.50500.0"},
    },
}
FRAMEWORK_PACKAGE = {"arduino": "framework-arduinoespressif32", "espidf": "framework-espidf"}

# arduino-esp32 tag → the ESP-IDF it was built from: tools/sdk/versions.txt at the tag (checked 2026-12-10; 2.0.16
# also read from an installed framework-arduinoespressif32 3.20016.0).
ARDUINO_ESP32 = {"2.0.14": "4.4.6", "2.0.15": "4.4.7", "2.0.16": "4.4.7", "2.0.17": "4.4.7"}

# ESP-IDF release → bundled component versions. mbedtls: MBEDTLS_VERSION_STRING in the espressif/mbedtls submodule
# commit that esp-idf's components/mbedtls/mbedtls points at for the tag (checked 2026-12-10, GitHub contents API).
# lwip: LWIP_VERSION_* in the esp-lwip submodule (4.4.7 from an installed arduino-esp32 2.0.16 SDK, 5.2.1 from
# esp-lwip at the submodule commit). Espressif ships its own forks with backports: the upstream version is what the
# fork is based on, not proof that every upstream fix is (or isn't) in it.
ESP_IDF = {
    "4.4.6": {"mbedtls": "2.28.4"},
    "4.4.7": {"mbedtls": "2.28.7", "lwip": "2.1.2"},
    "4.4.8": {"mbedtls": "2.28.8"},
    "5.1.2": {"mbedtls": "3.5.0"},
    "5.2.1": {"mbedtls": "3.5.2", "lwip": "2.1.3"},
    "5.3.0": {"mbedtls": "3.6.0"},
    "5.3.1": {"mbedtls": "3.6.0"},
    "5.4.0": {"mbedtls": "3.6.2"},
    "5.4.1": {"mbedtls": "3.6.2"},
    "5.5.0": {"mbedtls": "3.6.3"},
}

# ── libraries that vendor a C library ────────────────────────────────────────
# registry owner/name (lowercase) → the upstream it bundles, per library release.
# LibSSH-ESP32: LIBSSH_VERSION_* in src/libssh/libssh_version.h at each tag (checked 2026-12-10).
LIBS = {
    "ewpa/libssh-esp32": {"upstream": "libssh", "versions": {
        "5.5.0": "0.11.1", "5.5.1": "0.11.1", "5.6.0": "0.11.2", "5.7.0": "0.11.3", "5.8.0": "0.11.4",
        "5.9.0": "0.11.5", "5.10.0": "0.11.5"}},
}

# ── upstreams sieve may ask OSV about ────────────────────────────────────────
# repo: what OSV's git ranges name (informational; the query is by commit). commits: the peeled (^{}) commit of each
# release tag, from `git ls-remote --tags` (checked 2026-12-10). An annotated tag's own object id matches nothing.
UPSTREAM = {
    "mbedtls": {"label": "mbedTLS", "repo": "https://github.com/Mbed-TLS/mbedtls", "tag": "v{version}", "commits": {
        "2.28.4": "aeb97a18913a86f051afab11b2c92c6be0c2eb83",
        "2.28.7": "555f84735aecdbd76a566cf087ec8425dfb0c8ab",
        "2.28.8": "5a764e5555c64337ed17444410269ff21cb617b1",
        "3.5.0": "1ec69067fa1351427f904362c1221b31538c8b57",
        "3.5.2": "daca7a3979c22da155ec9dce49ab1abf3b65d3a9",
        "3.6.0": "2ca6c285a0dd3f33982dd57299012dacab1ff206",
        "3.6.2": "107ea89daaefb9867ea9121002fbbdf926780e98",
        "3.6.3": "22098d41c6620ce07cf8a0134d37302355e1e5ef",
    }},
    "libssh": {"label": "libssh", "repo": "https://git.libssh.org/projects/libssh.git", "tag": "libssh-{version}",
               "commits": {
        "0.11.1": "854795c654eda518ed6de6c1ebb4e2107fcb2e73",
        "0.11.2": "dff6c0821ed54f6fbf5b755af43f54cbb723b1b1",
        "0.11.3": "301d0e16dfa8a5cac1cff956b6880ca90eb82864",
        "0.11.4": "ca9c055d7c78ce357346ac7c2b14047568d47aa1",
        "0.11.5": "a09fdd00416e53b6ed436df6ff14339a4f884601",
    }},
}

# ── fixes OSV doesn't have ───────────────────────────────────────────────────
# OSV's git data for mbedTLS 2.28.x is badly incomplete: on 2026-12-10 the v2.28.7 commit matched 0 records, while
# Alpine's mbedtls 2.28.7-r0 had 19. This table is the Mbed TLS project's own advisories
# (https://mbed-tls.readthedocs.io/en/latest/security-advisories/, source: github.com/Mbed-TLS/mbedtls-docs
# security-advisories/*.md at 8ca94ff, 2026-11-24), the "Affects" and "Resolution" sections of every advisory from
# 2023-10 on, for the 2.x and 3.x lines only (ESP-IDF 4.4 ships 2.28.x, 5.x ships 3.x; earlier advisories were all
# fixed by 2.28.2). Each row: (CVE, severity, [(first affected or None, last affected or None, fixed in or "")],
# advisory page). 2.28 reached end of life at 2.28.10, so a 2.28 install hit by a later advisory gets the 3.6 fix.
# Left out on purpose: CVE-2024-45157 and CVE-2026-34877 (documentation-only changes), CVE-2025-66442 (LLVM
# select-optimize builds only; ESP-IDF builds with GCC), CVE-2026-50583 (driver-only ECC builds only), the 2026-07
# PKCS#7 weak-hash advisory (no CVE id), CVE-2026-54434 and CVE-2026-90471 (4.x only).
_ADV = "https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-"
MBEDTLS_FIXES = [
    ("CVE-2023-43615", "MEDIUM", [(None, "2.28.4", "2.28.5"), ("3.0.0", "3.4.1", "3.5.0")], "2023-10-1"),
    ("CVE-2023-45199", "HIGH", [("3.2.0", "3.4.1", "3.5.0")], "2023-10-2"),
    ("CVE-2024-23170", "MEDIUM", [(None, "2.28.6", "2.28.7"), ("3.0.0", "3.5.1", "3.5.2")], "2024-01-1"),
    ("CVE-2024-23775", "LOW", [(None, "2.28.6", "2.28.7"), ("3.0.0", "3.5.1", "3.5.2")], "2024-01-2"),
    ("CVE-2024-28960", "HIGH", [("2.18.0", "2.28.7", "2.28.8"), ("3.0.0", "3.5.2", "3.6.0")], "2024-03"),
    ("CVE-2024-45158", "HIGH", [("3.6.0", "3.6.0", "3.6.1")], "2024-08-2"),
    ("CVE-2024-45159", "MEDIUM", [("3.2.0", "3.6.0", "3.6.1")], "2024-08-3"),
    ("CVE-2024-49195", "HIGH", [("3.5.0", "3.6.1", "3.6.2")], "2024-10-1"),
    ("CVE-2025-27809", "HIGH", [(None, "2.28.9", "2.28.10"), ("3.0.0", "3.6.2", "3.6.3")], "2025-03-1"),
    ("CVE-2025-27810", "MEDIUM", [(None, "2.28.9", "2.28.10"), ("3.0.0", "3.6.2", "3.6.3")], "2025-03-2"),
    ("CVE-2025-52496", "MEDIUM", [(None, "3.6.3", "3.6.4")], "2025-06-1"),
    ("CVE-2025-52497", "MEDIUM", [(None, "3.6.3", "3.6.4")], "2025-06-2"),
    ("CVE-2025-49600", "MEDIUM", [("3.3.0", "3.6.3", "3.6.4")], "2025-06-3"),
    ("CVE-2025-49601", "MEDIUM", [("3.3.0", "3.6.3", "3.6.4")], "2025-06-4"),
    ("CVE-2025-49087", "MEDIUM", [("3.6.1", "3.6.3", "3.6.4")], "2025-06-5"),
    ("CVE-2025-48965", "MEDIUM", [(None, "3.6.3", "3.6.4")], "2025-06-6"),
    ("CVE-2025-47917", "HIGH", [(None, "3.6.3", "3.6.4")], "2025-06-7"),
    ("CVE-2025-59438", "MEDIUM", [(None, "3.6.4", "3.6.5")], "2025-10-invalid-padding-error"),
    ("CVE-2025-54764", "MEDIUM", [(None, "3.6.4", "3.6.5")], "2025-10-ssbleed-mstep"),
    ("CVE-2026-34876", "HIGH", [("3.1.0", "3.6.5", "3.6.6")], "2026-03-ccm-finish-boundary-check"),
    ("CVE-2026-34873", "HIGH", [("3.5.0", "3.6.5", "3.6.6")],
     "2026-03-client-impersonation-while-resuming-tls13-session"),
    ("CVE-2026-34871", "LOW", [(None, "3.6.5", "3.6.6")], "2026-03-dev-random"),
    ("CVE-2026-34875", "HIGH", [("3.5.0", "3.6.5", "3.6.6")], "2026-03-ffdh-buffer-overflow"),
    ("CVE-2026-34872", "MEDIUM", [(None, "3.6.5", "3.6.6")], "2026-03-ffdh-peerkey-checks"),
    ("CVE-2026-25833", "LOW", [("3.5.0", "3.6.5", "3.6.6")], "2026-03-inet-pton"),
    ("CVE-2026-34874", "HIGH", [("3.5.0", "3.6.5", "3.6.6")], "2026-03-null-pointer-dereference-x509"),
    ("CVE-2026-25835", "HIGH", [("2.18.0", "3.6.5", "3.6.6")], "2026-03-rng-cloning"),
    ("CVE-2026-25834", "LOW", [("3.3.0", "3.6.5", "3.6.6")], "2026-03-sigalg-injection"),
    ("CVE-2026-50584", "MEDIUM", [("2.12.0", "3.6.6", "3.6.7")], "2026-07-chacha20-counter-overflow-keystream-reuse"),
    ("CVE-2026-54435", "MEDIUM", [(None, "3.6.6", "3.6.7")], "2026-07-ecc-optimized-modp-side-channel"),
    ("CVE-2026-50581", "LOW", [(None, "3.6.6", "3.6.7")],
     "2026-07-extended-master-secret-calculation-failure-ignored"),
    ("CVE-2026-50713", "HIGH", [("3.6.3", "3.6.6", "3.6.7")],
     "2026-07-heap-corruption-early-renegotiation-corrupted-dtls-record"),
    ("CVE-2026-50640", "LOW", [("3.3.0", "3.6.6", "3.6.7")],
     "2026-07-ignored-tls13-resumption-secret-derivation-error"),
    ("CVE-2026-35336", "MEDIUM", [(None, "3.6.6", "3.6.7")], "2026-07-possible-buffer-overflow-ecdh-calc-secret"),
    ("CVE-2026-73064", "LOW", [("3.2.0", "3.6.6", "3.6.7")], "2026-07-random-generator-fault-tls-integrity"),
    ("CVE-2026-50587", "MEDIUM", [("2.17.0", "3.6.6", "3.6.7")],
     "2026-07-rsa-pkcs1-v15-decryption-timing-side-channel"),
    ("CVE-2026-54441", "LOW", [(None, "3.6.6", "3.6.7")], "2026-07-signature-algorithm-restrictions-certificate-chain"),
    # two flaws in one advisory: badmac_seen (up to 3.6.2) and dtls_srtp_info (2.25.0 to 3.6.6); 3.6.7 fixes both
    ("CVE-2026-50585", "MEDIUM", [(None, "3.6.6", "3.6.7")], "2026-07-ssl-session-reset-incomplete-context-reset"),
    ("CVE-2026-50580", "HIGH", [("1.3.10", "3.6.6", "3.6.7")], "2026-07-tls12-ecdhe-psk-client-buffer-overflow"),
    ("CVE-2026-50588", "LOW", [("3.3.0", "3.6.6", "3.6.7")], "2026-07-tls12-ecjpake-serverkeyexchange-oob-read"),
    ("CVE-2026-50586", "LOW", [("2.0.0", "3.6.6", "3.6.7")], "2026-07-tls12-newsessionticket-information-disclosure"),
    ("CVE-2026-73096", "MEDIUM", [("3.6.0", "3.6.6", "3.6.7")],
     "2026-07-tls13-early-data-integrity-failure-key-change"),
    ("CVE-2026-25832", "LOW", [("3.5.0", "3.6.6", "3.6.7")], "2026-07-tls13-hrr-unadvertised-group"),
    ("CVE-2026-50579", "HIGH", [("3.3.0", "3.6.6", "3.6.7")], "2026-07-use-after-free-pkcs7-free-reused-context"),
    ("CVE-2026-49300", "HIGH", [(None, "3.6.6", "3.6.7")], "2026-07-x509-ca-bit-forgery-invalid-basicconstraints"),
    ("CVE-2026-115492", "MEDIUM", [(None, None, "")], "2026-11-aes-rom-tables"),          # work-around only
    ("CVE-2026-90475", "HIGH", [(None, "3.6.7", "3.6.8")], "2026-11-crl-append-allocation-failure"),
    ("CVE-2026-116462", "MEDIUM", [(None, None, "")], "2026-11-crl-name-matching"),       # work-around only
    ("CVE-2026-90469", "HIGH", [("3.3.0", "3.6.7", "3.6.8")], "2026-11-ecjpake-buffer-overflow"),
    ("CVE-2026-115489", "HIGH", [(None, "3.6.7", "3.6.8")], "2026-11-mbedtls_x509_dn_gets-empty-sequence"),
    ("CVE-2026-93845", "MEDIUM", [(None, "3.6.7", "3.6.8")], "2026-11-p256m-secret-dependent-borrow-branches"),
    ("CVE-2026-50582", "LOW", [(None, "3.6.7", "3.6.8")], "2026-11-pkcs5-pkcs12-iteration-count"),
    ("CVE-2026-115488", "HIGH", [("2.22.0", "3.6.7", "3.6.8")], "2026-11-resize-heartbleed"),
    ("CVE-2026-93776", "HIGH", [(None, "3.6.7", "3.6.8")], "2026-11-sni-session-resumption-authentication-bypass"),
    ("CVE-2026-115493", "MEDIUM", [(None, "3.6.7", "3.6.8")], "2026-11-spectre-aes-gcm"),
    ("CVE-2026-93833", "MEDIUM", [(None, "3.6.7", "3.6.8")], "2026-11-spectre-cipher-ccm"),
    ("CVE-2026-93835", "MEDIUM", [(None, "3.6.7", "3.6.8")], "2026-11-spectre-ecdsa"),
    ("CVE-2026-93842", "LOW", [(None, "3.6.7", "3.6.8")], "2026-11-spectre-psa-load"),
    ("CVE-2026-93831", "HIGH", [("3.3.0", "3.6.7", "3.6.8")], "2026-11-tls12-resumption-with-tls13-ticket"),
    ("CVE-2026-93777", "LOW", [(None, "3.6.7", "3.6.8")],
     "2026-11-tls12-server-accepts-disallowed-certificate-verify-algorithms"),
    ("CVE-2026-116375", "HIGH", [("3.0.0", "3.6.7", "3.6.8")], "2026-11-tls-1-3-hrr-can-bypass-sni"),
    ("CVE-2026-115491", "LOW", [("3.6.0", "3.6.7", "3.6.8")], "2026-11-tls13-session-ticket-memory-leak"),
    ("CVE-2026-93843", "LOW", [("3.1.0", "3.6.7", "3.6.8")], "2026-11-tls13-transform-resource-leak"),
    ("CVE-2026-115490", "HIGH", [("3.2.0", "3.6.7", "3.6.8")], "2026-11-tls-version-confusion"),
    ("CVE-2026-93844", "HIGH", [(None, "3.6.7", "3.6.8")], "2026-11-vbl_buffer_resize"),
    ("CVE-2026-90470", "MEDIUM", [(None, "3.6.7", "3.6.8")], "2026-11-wildcard-type-confusion"),
]
FIXES = {"mbedtls": MBEDTLS_FIXES}

# What a finding says when it comes from these tables: the upstream fix version can't simply be installed, the
# vendor's next platform or library release has to carry it.
STATUS_FIXED = "fixed upstream (check vendor release)"
STATUS_ADVISORY = "affected (upstream advisory; check vendor release)"
STATUS_GIT = "affected (upstream git; check vendor release)"


def _v(s):
    return tuple(int(x) for x in re.findall(r"\d+", s))


def framework_version(pkg_version):
    """framework-* package version → upstream release: '3.20016.0' → '2.0.16', '~3.50201.0' → '5.2.1'."""
    m = re.match(r"^[~^=]?\s*3\.(\d{5})\.\d+$", (pkg_version or "").strip())
    if not m:
        return None
    n = m.group(1)
    return f"{int(n[:-4])}.{int(n[-4:-2])}.{int(n[-2:])}"


def commit(upstream, version):
    """→ (repo, peeled commit) for a pinned upstream release, or None."""
    u = UPSTREAM.get(upstream) or {}
    sha = (u.get("commits") or {}).get(version)
    return (u["repo"], sha) if sha else None


def fixes(upstream, version):
    """Curated advisories for one upstream release → {CVE: {fixed, severity, url}}."""
    out = {}
    have = _v(version)
    for cve, sev, ranges, slug in FIXES.get(upstream, []):
        for lo, hi, fix in ranges:
            if (lo is None or _v(lo) <= have) and (hi is None or have <= _v(hi)):
                out[cve] = {"fixed": fix, "severity": sev, "url": _ADV + slug + "/",
                            "status": STATUS_FIXED if fix else STATUS_ADVISORY}
                break
    return out
