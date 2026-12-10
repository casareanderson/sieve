"""platformio.ini (ESP32 firmware) in `sieve path`: the ini parser, lib_deps forms, .pio/libdeps, the curated upstream
map, and what is (and isn't) sent to OSV."""
import json

import pytest

from sieve import cli, embedded, intel, osv, platformio, projects

LIBSSH = embedded.UPSTREAM["libssh"]["commits"]["0.11.5"]
MBEDTLS = embedded.UPSTREAM["mbedtls"]["commits"]["2.28.7"]


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def piopm(d, name, version, owner=None, uri=None, where=""):
    write(d / where / ".piopm", json.dumps({"type": "library", "name": name, "version": version, "spec": {
        "owner": owner, "id": None, "name": name, "requirements": None, "uri": uri}}))


def ini(tmp_path, text):
    p = tmp_path / "platformio.ini"
    write(p, text)
    return platformio.parse_ini(str(p))


# ── the ini file ─────────────────────────────────────────────────────────────
def test_env_base_extends_and_interpolation(tmp_path):
    cfg = ini(tmp_path, """
[platformio]
default_envs = a

[common]
flags = -DCOMMON
deps = owner/one@1.0.0

[env]
framework = arduino
platform = espressif32@6.7.0   ; inline comment

[env:a]
lib_deps =
    ${common.deps}
    owner/two @ 2.0.0  ; pinned
board = ${env.framework}-board

[env:b]
extends = env:a, common
build_flags = ${this.flags} ${env:a.board}
lib_deps = ${env:a.lib_deps}
    owner/three@^3
""")
    assert sorted(cfg.envs()) == ["a", "b"]
    assert cfg.get("env:a", "framework") == "arduino"                    # from [env]
    assert cfg.get("env:a", "platform") == "espressif32@6.7.0"
    assert cfg.get("env:a", "board") == "arduino-board"                  # ${env.key}
    assert platformio.multi(cfg.get("env:a", "lib_deps")) == ["owner/one@1.0.0", "owner/two @ 2.0.0"]
    assert cfg.get("env:b", "build_flags") == "-DCOMMON arduino-board"   # ${this.key} via extends, ${env:x.key}
    assert platformio.multi(cfg.get("env:b", "lib_deps")) == ["owner/one@1.0.0", "owner/two @ 2.0.0",
                                                               "owner/three@^3"]
    assert cfg.notes == []


def test_extends_later_wins_like_platformio(tmp_path):
    cfg = ini(tmp_path, "[x]\nv = 1\n[y]\nv = 2\n[env:e]\nextends = x, y\n")
    assert cfg.get("env:e", "v") == "2"                                  # PlatformIO pops the last extends first


def test_extends_cycle_and_deep_and_unresolved(tmp_path):
    cfg = ini(tmp_path, """
[env:a]
extends = env:b
own = a
[env:b]
extends = env:a
loop = ${env:b.loop}x
who = ${this.__env__}
home = ${sysenv.HOME}
missing = ${nope.key}
""")
    assert cfg.get("env:a", "own") == "a"
    assert cfg.get("env:b", "own") == "a"                                # through the cycle, once
    assert cfg.get("env:a", "absent") is None
    assert any("extends cycle" in n for n in cfg.notes)
    assert "${env:b.loop}" in cfg.get("env:b", "loop")                   # self-reference: stops at depth 10
    assert any("more than 10 deep" in n for n in cfg.notes)
    assert cfg.get("env:b", "who") == "${this.__env__}"
    assert cfg.get("env:b", "home") == "${sysenv.HOME}"
    assert cfg.get("env:b", "missing") == "${nope.key}"
    assert {"${this.__env__} left unresolved", "${sysenv.HOME} left unresolved", "${nope.key} not found"} \
        <= set(cfg.notes)


def test_extra_configs(tmp_path):
    write(tmp_path / "extra" / "more.ini", "[env:more]\nplatform = espressif32@6.7.0\nframework = arduino\n")
    cfg = ini(tmp_path, "[platformio]\nextra_configs = extra/*.ini\n[env:main]\nplatform = espressif32\n")
    assert sorted(cfg.envs()) == ["main", "more"]
    assert cfg.get("env:more", "platform") == "espressif32@6.7.0"


def test_unreadable_ini_is_partial(tmp_path):
    write(tmp_path / "platformio.ini", "lib_deps = no section header\n")
    t = projects.scan_path(str(tmp_path))
    assert t.status == "partial"
    assert any(n.startswith("platformio.ini: not read (") for n in t.notes)


# ── lib_deps forms ───────────────────────────────────────────────────────────
@pytest.mark.parametrize("raw, want", [
    ("owner/name@^1.2", {"kind": "registry", "owner": "owner", "name": "name", "req": "^1.2", "version": None}),
    ("name@~1.2", {"kind": "registry", "owner": None, "name": "name", "req": "~1.2", "version": None}),
    ("owner/name @ 1.2.3", {"kind": "registry", "owner": "owner", "name": "name", "version": "1.2.3"}),
    ("owner/name@=1.2.3", {"version": "1.2.3"}),
    ("name@>=1.0.0", {"version": None}),
    ("Name", {"kind": "registry", "owner": None, "name": "Name", "version": None}),
    ("custom=https://example.net/archive/lib-1.0.zip",
     {"kind": "url", "name": "custom", "uri": "https://example.net/archive/lib-1.0.zip"}),
    ("https://github.com/acme/Some-Lib.git#1.2.0",
     {"kind": "git", "owner": "acme", "name": "Some-Lib", "ref": "1.2.0", "version": "1.2.0"}),
    ("https://github.com/acme/Some-Lib", {"kind": "git", "owner": "acme", "name": "Some-Lib", "version": None}),
    ("https://github.com/acme/Some-Lib.git#main", {"kind": "git", "ref": "main", "version": None}),
    ("git+https://example.net/team/repo#v2.0.1", {"kind": "git", "name": "repo", "version": "2.0.1"}),
    ("git@github.com:acme/repo.git#abc123", {"kind": "git", "owner": "acme", "name": "repo", "ref": "abc123",
                                             "version": None}),
    ("symlink://../shared/mylib", {"kind": "local", "name": "mylib"}),
    ("file://./lib/other", {"kind": "local", "name": "other"}),
    ("../relative/lib", {"kind": "local", "name": "lib"}),
])
def test_parse_dep_forms(raw, want):
    got = platformio.parse_dep(raw)
    assert {k: got[k] for k in want} == want


def test_platform_forms_and_override(tmp_path):
    cfg = ini(tmp_path, """
[env:reg]
platform = platformio/espressif32 @ 6.7.0
framework = arduino
[env:git]
platform = https://github.com/platformio/platform-espressif32.git#v6.7.0
framework = espidf
[env:range]
platform = espressif32@~6.7.0
framework = arduino
[env:zip]
platform = https://example.net/platform-espressif32.zip
framework = arduino
[env:over]
platform = espressif32@6.7.0
framework = arduino
platform_packages = platformio/framework-arduinoespressif32 @ 3.20014.0
[env:overgit]
platform = espressif32@6.7.0
framework = arduino
platform_packages = framework-arduinoespressif32 @ https://github.com/espressif/arduino-esp32.git#2.0.17
[env:fork]
platform = espressif32@6.7.0
framework = arduino
platform_packages = framework-arduinoespressif32 @ https://github.com/someone/arduino-esp32.git#2.0.17
""")
    assert platformio._platform(cfg, "reg")[1]["framework-arduinoespressif32"] == "3.20016.0"
    assert platformio._platform(cfg, "git")[1]["framework-espidf"] == "3.50201.0"
    assert platformio._platform(cfg, "range")[2] == "platform version not pinned"
    assert platformio._platform(cfg, "zip")[1] is None
    assert platformio._override(cfg, "over") == {"framework-arduinoespressif32": "2.0.14"}
    assert platformio._override(cfg, "overgit") == {"framework-arduinoespressif32": "2.0.17"}
    assert platformio._override(cfg, "fork") == {"framework-arduinoespressif32": None}

    r = platformio.scan(str(tmp_path / "platformio.ini"))
    cov = {(c["component"], c["version"]): c for c in r["coverage"]}
    assert "espressif32@6.7.0 → arduino-esp32 2.0.16 → ESP-IDF 4.4.7 → mbedTLS 2.28.7" \
        in cov[("mbedTLS", "2.28.7")]["via"]
    assert cov[("mbedTLS", "3.5.2")]["envs"] == ["git"]                  # espidf 5.2.1 → mbedTLS 3.5.2
    assert "platform_packages framework-arduinoespressif32 → arduino-esp32 2.0.14 → ESP-IDF 4.4.6" \
        in cov[("mbedTLS", "2.28.4")]["via"]                            # override beats the platform's 2.0.16
    assert cov[("mbedTLS", "2.28.7")]["envs"] == ["reg", "overgit"]       # 2.0.17 is also ESP-IDF 4.4.7
    assert not cov[("arduino", "")]["checked"] and cov[("arduino", "")]["envs"] == ["fork"]
    assert not cov[("espressif32", "")]["checked"]                       # the ~6.7.0 range
    assert cov[("lwIP", "2.1.2")]["checked"] is False


def test_framework_version_decode():
    assert embedded.framework_version("3.20016.0") == "2.0.16"
    assert embedded.framework_version("~3.50201.0") == "5.2.1"
    assert embedded.framework_version("2.0.16") is None


# ── .pio/libdeps ─────────────────────────────────────────────────────────────
def test_resolved_order_piopm_json_properties_declared(tmp_path):
    write(tmp_path / "platformio.ini", """
[env:e]
platform = espressif32@6.7.0
framework = arduino
lib_deps =
    acme/Alpha@^1.0
    acme/Beta@^2.0
    Gamma
    acme/Delta@4.0.0
""")
    libs = tmp_path / ".pio" / "libdeps" / "e"
    piopm(libs / "Alpha", "Alpha", "1.4.0", owner="acme")
    write(libs / "Alpha" / "library.json", json.dumps({"name": "Alpha", "version": "9.9.9"}))
    write(libs / "Beta" / "library.json", json.dumps({"name": "Beta", "version": "2.3.0",
                                                       "dependencies": {"Epsilon": "*"}}))
    write(libs / "Beta" / "library.properties", "name=Beta\nversion=8.8.8\n")
    write(libs / "Gamma" / "library.properties", "name=Gamma\nversion=0.5.0\ndepends=Zeta (>=1.0), Alpha\n")
    piopm(libs / "Vcs", "Vcs", "0.1.0+sha.abc1234", uri="git+https://example.net/team/vcs", where=".git")
    write(libs / "integrity.dat", "x")
    got = {(x["name"], x["version"], x["source"]) for x in platformio.installed(str(tmp_path), "e")}
    assert got == {("Alpha", "1.4.0", ".piopm"), ("Beta", "2.3.0", "library.json"),
                   ("Gamma", "0.5.0", "library.properties"), ("Vcs", "0.1.0", ".piopm")}
    assert [x["sha"] for x in platformio.installed(str(tmp_path), "e") if x["name"] == "Vcs"] == ["abc1234"]

    cov = {c["component"]: c for c in platformio.scan(str(tmp_path / "platformio.ini"))["coverage"]}
    assert cov["Alpha"]["version"] == "1.4.0"                         # resolved beats declared ^1.0
    assert cov["Delta"]["version"] == "4.0.0"                         # declared only (not installed)
    assert {"Epsilon", "Zeta", "Vcs"} <= set(cov)                     # transitive and undeclared ones are added
    assert all(not c["checked"] for k, c in cov.items() if k not in ("mbedTLS",))


def test_pio_dir_is_not_walked(tmp_path):
    write(tmp_path / ".pio" / "libdeps" / "e" / "x" / "package-lock.json", "{broken")
    write(tmp_path / ".pio" / "build" / "platformio.ini", "not an ini")
    write(tmp_path / "requirements.txt", "idna==3.4\n")
    t = projects.scan_path(str(tmp_path))
    assert t.status == "ok" and t.pkgs == [("PyPI", "idna", "3.4", "idna", "3.4")]


# ── the worked example (a Cardputer-style project) ───────────────────────────
CARDPUTER_INI = """
[platformio]
default_envs = wake

[env:wake]
platform = espressif32@6.7.0
board = esp32-s3-devkitc-1
framework = arduino
lib_deps =
    m5stack/M5Cardputer@1.1.1
    bblanchon/ArduinoJson@7.4.2
    ewpa/LibSSH-ESP32@5.10.0

[env:wake_wg]
extends = env:wake
lib_deps =
    ${env:wake.lib_deps}
    ciniml/WireGuard-ESP32@0.1.5

[env:tip]
platform = espressif32@6.7.0
board = esp32-s3-devkitc-1
framework = arduino
lib_deps =
    https://github.com/m5stack/M5Cardputer.git#1.2.0
    https://git.example.net/private/secret-lib.git#7f3e2d1
"""


def cardputer(tmp_path):
    write(tmp_path / "platformio.ini", CARDPUTER_INI)
    libs = tmp_path / ".pio" / "libdeps" / "wake"
    piopm(libs / "M5Cardputer", "M5Cardputer", "1.1.1", owner="m5stack")
    write(libs / "M5Cardputer" / "library.json", json.dumps({"name": "M5Cardputer", "version": "1.1.1",
          "dependencies": {"M5Unified": "*", "M5GFX": "*", "IRremote": "*"}}))
    for name, ver, owner in (("M5Unified", "0.3.1", "m5stack"), ("M5GFX", "0.3.1", "m5stack"),
                             ("IRremote", "5.0.0", "z3t0"), ("ArduinoJson", "7.4.2", "bblanchon"),
                             ("LibSSH-ESP32", "5.10.0", "ewpa")):
        piopm(libs / name, name, ver, owner=owner)
    tip = tmp_path / ".pio" / "libdeps" / "tip"
    piopm(tip / "M5Cardputer", "M5Cardputer", "1.1.1+sha.2d4fa66", uri="git+https://github.com/m5stack/M5Cardputer.git",
          where=".git")
    return tmp_path


def git_vuln(vid, introduced, fixed):
    return {"id": vid, "modified": "m", "summary": f"{vid} summary",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"ranges": [{"type": "GIT", "repo": "https://gitlab.com/libssh/libssh-mirror",
                                      "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}


def test_cardputer_scan_target(tmp_path):
    t = projects.scan_path(str(cardputer(tmp_path)))
    assert t.status == "ok"
    gits = [p for p in t.pkgs if p[0] == "GIT"]
    assert gits == [("GIT", embedded.UPSTREAM["libssh"]["repo"], "commit:" + LIBSSH, "libssh", "0.11.5"),
                    ("GIT", embedded.UPSTREAM["mbedtls"]["repo"], "commit:" + MBEDTLS, "mbedtls", "2.28.7")]
    note = next(n for n in t.notes if n.startswith("platformio: "))
    assert note.startswith("platformio: 2 checked via upstream (mbedTLS 2.28.7, libssh 0.11.5; OSV git data, "
                           "incomplete), ")
    for name in ("ArduinoJson 7.4.2", "M5Cardputer 1.1.1", "M5Unified 0.3.1", "IRremote 5.0.0",
                 "WireGuard-ESP32 0.1.5", "ESP-IDF 4.4.7", "lwIP 2.1.2", "M5Cardputer 1.2.0", "secret-lib"):
        assert name in note.split("not checked (", 1)[1]
    assert any("backports" in n for n in t.notes)
    cov = {(c["component"], c["version"]): c for c in t.coverage}
    assert cov[("libssh", "0.11.5")]["envs"] == ["wake", "wake_wg"]
    assert cov[("M5Cardputer", "1.2.0")]["why"] == "git dependency, no upstream mapping"
    assert cov[("mbedTLS", "2.28.7")]["file"] == "platformio.ini"


def test_cardputer_findings_via_and_privacy(fake, monkeypatch, tmp_path, capsys):
    proj = cardputer(tmp_path / "proj")
    vulns = {"CVE-2026-15370": git_vuln("CVE-2026-15370", "894e07ae", "b0rk"),
             # OSV's git record for an mbedTLS CVE the curated table also has: the table fills in the fix
             "CVE-2024-28960": dict(git_vuln("CVE-2024-28960", "4cb87f40", "5a764e55"), affected=[{"ranges": [
                 {"type": "GIT", "repo": "https://github.com/Mbed-TLS/mbedtls",
                  "events": [{"introduced": "0"}, {"fixed": "5a764e55"}]}]}])}
    s = fake(hits={("GIT", "commit:" + LIBSSH): ["CVE-2026-15370"], ("GIT", "commit:" + MBEDTLS): ["CVE-2024-28960"]},
             vulns=vulns)
    real = osv.OSV
    monkeypatch.setattr(osv, "OSV", lambda path, session=None: real(":memory:", session=s))
    monkeypatch.setattr(intel, "kev_set", lambda d: set())
    rc = cli.main(["path", str(proj), "--json", "--no-epss", "--cache", str(tmp_path / "c.db")])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    target = out["targets"][0]
    assert target["status"] == "ok"
    assert {c["component"] for c in target["coverage"]} >= {"mbedTLS", "libssh", "ArduinoJson", "ESP-IDF"}
    rows = {(f["package"], f["id"]): f for f in out["findings"]}

    ssh = rows[("libssh", "CVE-2026-15370")]
    assert ssh["via"] == "ewpa/LibSSH-ESP32@5.10.0 → libssh 0.11.5"
    assert ssh["status"] == "affected (upstream git; check vendor release)" and ssh["fixed"] == ""
    assert ssh["severity"] == "CRITICAL"

    both = rows[("mbedtls", "CVE-2024-28960")]                          # OSV row, fix from the advisory table
    assert both["fixed"] == "2.28.8" and both["status"] == "fixed upstream (check vendor release)"
    assert both["via"] == "espressif32@6.7.0 → arduino-esp32 2.0.16 → ESP-IDF 4.4.7 → mbedTLS 2.28.7"
    curated = rows[("mbedtls", "CVE-2025-27809")]                       # only in the advisory table
    assert curated["fixed"] == "2.28.10" and curated["severity"] == "HIGH"
    assert curated["url"].startswith("https://mbed-tls.readthedocs.io/en/latest/security-advisories/")
    nofix = rows[("mbedtls", "CVE-2026-116462")]
    assert nofix["fixed"] == "" and nofix["status"] == "affected (upstream advisory; check vendor release)"
    assert ("mbedtls", "CVE-2024-23170") not in rows                     # fixed in 2.28.7 itself
    assert all(f.get("via") for f in out["findings"])

    # privacy: only the curated upstream commits went to OSV, nothing from the project's lib_deps
    assert s.queries == [{"commit": LIBSSH}, {"commit": MBEDTLS}]
    sent = json.dumps(s.queries) + " ".join(s.gets)
    for leak in ("example.net", "secret-lib", "7f3e2d1", "M5Cardputer", "2d4fa66", "github.com/m5stack"):
        assert leak not in sent


def test_baseline_saved_when_only_unmapped_libraries(monkeypatch, tmp_path, capsys):
    """Unmapped libraries are 'not checked' in the notes, not a partial target: --new must still save a baseline."""
    proj = tmp_path / "p"
    write(proj / "platformio.ini", "[env:e]\nplatform = atmelavr@5.0.0\nframework = arduino\nlib_deps = a/b@1.0.0\n")
    monkeypatch.setattr(intel, "kev_set", lambda d: set())
    cache = tmp_path / "c" / "sieve.db"
    assert cli.main(["path", str(proj), "--new", "--no-epss", "--cache", str(cache)]) == 0
    err = capsys.readouterr().err
    assert "baseline saved" in err


def test_match_commit_query_and_extra_fixes_hook(fake):
    pk = ("GIT", "https://example.net/up.git", "commit:" + "a" * 40, "up", "1.0")
    s = fake()
    extra = {pk[:3]: {"CVE-2099-1": {"fixed": "1.1", "severity": "LOW", "url": "https://example.net/a",
                                     "status": embedded.STATUS_FIXED}},
             ("GIT", "x", "commit:other"): {"CVE-2099-2": {"fixed": "", "severity": "LOW", "url": "u"}}}
    rows = osv.match(osv.OSV(":memory:", session=s), [pk], set(), target="t", extra_fixes=extra)
    assert s.queries == [{"commit": "a" * 40}]
    assert [(r["id"], r["fixed"], r["status"], r["url"]) for r in rows] == [
        ("CVE-2099-1", "1.1", embedded.STATUS_FIXED, "https://example.net/a")]


def test_curated_fixes_ranges():
    f = embedded.fixes("mbedtls", "2.28.7")
    assert "CVE-2024-23170" not in f and f["CVE-2024-28960"]["fixed"] == "2.28.8"
    assert f["CVE-2026-115488"]["fixed"] == "3.6.8"                     # 2.28 is end of life: the 3.6 fix
    g = embedded.fixes("mbedtls", "3.5.2")
    assert "CVE-2024-45158" not in g and g["CVE-2024-49195"]["fixed"] == "3.6.2"
    assert embedded.fixes("mbedtls", "3.6.8").keys() == {"CVE-2026-115492", "CVE-2026-116462"}   # work-around only
    assert embedded.fixes("libssh", "0.11.5") == {}


def test_curated_map_is_consistent():
    for releases in embedded.PLATFORMS.values():
        for pins in releases.values():
            assert embedded.framework_version(pins["framework-arduinoespressif32"]) in embedded.ARDUINO_ESP32
            assert embedded.framework_version(pins["framework-espidf"]) in embedded.ESP_IDF
    for idf in embedded.ARDUINO_ESP32.values():
        assert idf in embedded.ESP_IDF
    for comp in embedded.ESP_IDF.values():
        assert comp["mbedtls"] in embedded.UPSTREAM["mbedtls"]["commits"]
    for lib in embedded.LIBS.values():
        for v in lib["versions"].values():
            assert v in embedded.UPSTREAM[lib["upstream"]]["commits"]
    for u in embedded.UPSTREAM.values():
        assert all(len(c) == 40 and int(c, 16) >= 0 for c in u["commits"].values())
