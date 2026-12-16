"""platformio.ini: the C libraries an ESP32 firmware build pulls in, for `sieve path`.

Standard library only. What it reads, per [env:NAME]:

  platform           espressif32@6.7.0, platformio/espressif32 @ 6.7.0, or the platform's git URL with #vX.Y.Z.
                     A range (~6.7.0) or a zip URL can't be pinned to one release: "not checked".
  framework          arduino / espidf → the framework package the platform release pins (embedded.PLATFORMS).
  platform_packages  framework-arduinoespressif32 @ 3.20017.0, or @ Espressif's own git URL #2.0.17: overrides the
                     framework the platform would pick. Anything else there: "not checked".
  lib_deps           owner/name@^1.2, name@~1.2, owner/name @ 1.2.3, name=https://..., https://.../x.git#tag,
                     git+https://..., git@host:o/r.git#ref, symlink:// and file:// (local), a bare name.
                     Only @1.2.3 or @=1.2.3 is an exact version.

Sections: [platformio], [env] as the base of every [env:NAME], custom sections, `extends` (in order, cycles are
cut), ${section.key} / ${env:NAME.key} / ${env.key} / ${this.key} (at most 10 deep) and extra_configs.
${sysenv.*} and ${this.__env__} are left as they are, with a note: their value depends on the build machine.

When the project has been built, `.pio/libdeps/<env>/<lib>/` says what was really installed: `.piopm` (in the
library directory, or in its .git/.hg/.svn directory for a VCS install), then library.json, then library.properties.
A resolved version beats the declared one, and libraries pulled in by other libraries are added.

Nothing from the project is sent anywhere: a library or framework is checked only when embedded.py maps it to an
upstream release, and then only that upstream's own repository commit goes to OSV.
"""
import configparser
import glob
import json
import os
import re
from urllib.parse import urlparse

from . import embedded

VAR = re.compile(r"\$\{(?:([^.}()]+)\.)?([^}]+)\}")        # PlatformIO's own pattern (project/config.py)
EXACT = re.compile(r"^=?\s*v?(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?)$")
VERSION_TAG = re.compile(r"^v?(\d+(?:\.\d+){1,3})$")
MAX_DEPTH = 10
GIT_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "bitbucket.com")
ARCHIVES = (".zip", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")


class Unreadable(ValueError):
    pass


def multi(value):
    """A multi-value option → items: one per line, or comma separated on one line; comments dropped."""
    if not value:
        return []
    out = []
    for item in value.split("\n" if "\n" in value else ", "):
        item = re.sub(r"\s+;.*$", "", item.strip()).strip()
        if item and not item.startswith((";", "#")):
            out.append(item)
    return out


class Config:
    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.dir = os.path.dirname(self.path)
        self.notes = []
        self.files = []
        self.p = configparser.RawConfigParser(inline_comment_prefixes=(";",), comment_prefixes=(";", "#"),
                                              strict=False, interpolation=None)
        self._read(self.path)

    def _note(self, msg):
        if msg not in self.notes:
            self.notes.append(msg)

    def _read(self, path):
        if path in self.files:
            return
        self.files.append(path)
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                self.p.read_file(f, path)
        except OSError as e:
            if path == self.path:
                raise Unreadable(e.strerror or str(e)) from e
            self._note(f"extra_configs {os.path.relpath(path, self.dir)} not read")
            return
        except configparser.Error as e:
            raise Unreadable(str(e).splitlines()[0][:120]) from e
        raw = self.p.get("platformio", "extra_configs", fallback="")
        for pattern in multi(raw):
            pattern = os.path.expanduser(pattern)
            for item in sorted(glob.glob(os.path.join(self.dir, pattern), recursive=True)):
                self._read(os.path.abspath(item))

    def envs(self):
        return [s[4:] for s in self.p.sections() if s.startswith("env:")]

    def walk(self, section):
        """Sections a value is looked up in, first match wins: the section, what it extends, then [env]."""
        queue = ["env", section] if section.startswith("env:") else [section]
        done = []
        while queue:
            s = queue.pop()
            if s in done:
                if s != "env":
                    self._note(f"extends cycle at [{s}] cut")
                continue
            done.append(s)
            if not self.p.has_section(s):
                continue
            yield s
            if self.p.has_option(s, "extends"):
                queue.extend(multi(self.p.get(s, "extends")))

    def get(self, section, option, _depth=0):
        for s in self.walk(section):
            if self.p.has_option(s, option):
                return self._expand(section, self.p.get(s, option), _depth)
        return None

    def _expand(self, section, value, depth):
        if "${" not in (value or ""):
            return value

        def sub(m):
            sec, opt = m.group(1), m.group(2)
            if sec is None:                          # ${PROJECT_DIR} and SCons variables: build-time only
                return m.group(0)
            if sec == "sysenv":
                self._note(f"${{sysenv.{opt}}} left unresolved")
                return m.group(0)
            if sec == "this":
                if opt == "__env__":
                    self._note("${this.__env__} left unresolved")
                    return m.group(0)
                sec = section
            if depth >= MAX_DEPTH:
                self._note(f"${{{sec}.{opt}}} nested more than {MAX_DEPTH} deep, left unresolved")
                return m.group(0)
            v = self.get(sec, opt, depth + 1)
            if v is None:
                self._note(f"${{{sec}.{opt}}} not found")
                return m.group(0)
            return v
        return VAR.sub(sub, value)


def parse_ini(path):
    """→ Config. Raises Unreadable when the file isn't an ini file configparser can read."""
    return Config(path)


# ── dependency specs ─────────────────────────────────────────────────────────
def _strip_archive(name):
    for ext in ARCHIVES + (".git",):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def parse_dep(raw):
    """One lib_deps (or platform) entry → dict: kind (registry, git, url, local), owner, name, req, version (exact
    only), uri, ref. A git URL's host, owner and ref are kept for matching against embedded.LIBS; none of it is
    ever sent anywhere."""
    s = raw.strip()
    d = {"raw": s, "kind": "registry", "owner": None, "name": None, "req": None, "version": None, "uri": None,
         "ref": None}
    if s.startswith(("symlink://", "file://")):
        d.update(kind="local", name=os.path.basename(s.split("://", 1)[1].rstrip("/")))
        return d
    m = re.match(r"^([^=/:@\s]+)\s*=\s*(.+)$", s)            # name=https://... (a custom name)
    if m and not s.startswith("id="):
        d["name"], s = m.group(1), m.group(2).strip()
        if s.startswith(("symlink://", "file://")):
            d["kind"] = "local"
            return d
    scp = re.match(r"^[\w.-]+@([\w.-]+):(?!//)(.+)$", s)      # git@host:owner/repo.git#ref
    if re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I) or scp:
        uri, _, ref = s.partition("#")
        d["uri"], d["ref"] = uri, ref or None
        if scp:
            host, path, scheme = scp.group(1), scp.group(2).partition("#")[0], "git"
        else:
            u = urlparse(uri)
            host, path, scheme = (u.hostname or ""), u.path, u.scheme
        parts = [x for x in path.split("/") if x]
        git = (scheme.startswith("git") or uri.endswith(".git") or
               (host in GIT_HOSTS and not path.endswith(ARCHIVES) and "/releases/download/" not in path))
        d["kind"] = "git" if git else "url"
        if parts and host in GIT_HOSTS:
            d["owner"] = parts[0]
        if not d["name"] and parts:
            d["name"] = _strip_archive(parts[1] if git and len(parts) > 1 else parts[-1])
        if git and ref and VERSION_TAG.match(ref):
            d["version"] = VERSION_TAG.match(ref).group(1)
        return d
    if s.startswith((".", "/", "~")):
        d.update(kind="local", name=os.path.basename(s.rstrip("/")))
        return d
    name = s
    if "@" in s:
        left, _, req = s.rpartition("@")
        if not any(c in req for c in ":/"):
            name, d["req"] = left.strip(), req.strip()
    if name.count("/") == 1:
        d["owner"], name = (x.strip() for x in name.split("/"))
    d["name"] = d["name"] or name
    if d["req"]:
        m = EXACT.match(d["req"])
        if m:
            d["version"] = m.group(1)
    return d


# ── what a build installed ───────────────────────────────────────────────────
def _json(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            v = json.load(f)
        return v if isinstance(v, dict) else None
    except (OSError, ValueError):
        return None


def _properties(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return dict(ln.split("=", 1) for ln in (x.strip() for x in f) if "=" in ln and not ln.startswith("#"))
    except OSError:
        return None


def _manifest_deps(lj, lp):
    if lj is not None:
        deps = lj.get("dependencies") or []
        if isinstance(deps, dict):
            return [parse_dep(f"{n}@{v}" if isinstance(v, str) and v.strip() else n) for n, v in deps.items()]
        out = []
        for x in deps if isinstance(deps, list) else []:
            if isinstance(x, dict) and x.get("name"):
                nm = f"{x['owner']}/{x['name']}" if x.get("owner") else x["name"]
                out.append(parse_dep(f"{nm}@{x['version']}" if x.get("version") else nm))
        return out
    if lp is not None:
        return [parse_dep(re.sub(r"\s*\(.*\)$", "", n)) for n in (lp.get("depends") or "").split(",") if n.strip()]
    return []


def installed(project_dir, env):
    """.pio/libdeps/<env>/* → [dict(name, owner, version, sha, uri, source, deps)]."""
    base = os.path.join(project_dir, ".pio", "libdeps", env)
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    out = []
    for n in names:
        d = os.path.join(base, n)
        if not os.path.isdir(d):
            continue
        meta = None
        for loc in (".git", ".hg", ".svn", ""):
            meta = _json(os.path.join(d, loc, ".piopm"))
            if meta:
                break
        lj = _json(os.path.join(d, "library.json"))
        lp = _properties(os.path.join(d, "library.properties"))
        lib = {"name": n, "owner": None, "version": None, "sha": None, "uri": None, "source": None,
               "deps": _manifest_deps(lj, lp)}
        if meta and meta.get("version"):
            spec = meta.get("spec") or {}
            ver, _, sha = str(meta["version"]).partition("+sha.")
            lib.update(name=meta.get("name") or n, owner=spec.get("owner"), version=ver, sha=sha or None,
                       uri=spec.get("uri") or spec.get("url"), source=".piopm")
        elif lj and lj.get("version"):
            lib.update(name=lj.get("name") or n, version=str(lj["version"]), source="library.json")
        elif lp and lp.get("version"):
            lib.update(name=lp.get("name") or n, version=lp["version"].strip(), source="library.properties")
        out.append(lib)
    return out


# ── the scan ─────────────────────────────────────────────────────────────────
def _platform(cfg, env):
    """→ (platform label, {framework name: (upstream release or None, how it was chosen)}) or (label, None, why)."""
    raw = cfg.get(f"env:{env}", "platform") or ""
    d = parse_dep(raw) if raw else None
    if not d:
        return "", None, "no platform"
    name, version = d["name"], d["version"]
    if d["kind"] == "git" and d["owner"] == "platformio" and (name or "").startswith("platform-"):
        name = name[len("platform-"):]
    elif d["kind"] != "registry" or d["owner"] not in (None, "platformio"):
        return d["raw"], None, "platform from a URL or another owner"
    label = f"{name}@{version}" if version else name
    pinned = embedded.PLATFORMS.get(name, {}).get(version or "")
    if not version:
        return label, None, "platform version not pinned"
    if pinned is None:
        return label, None, "platform release not in sieve's map"
    return label, pinned, ""


def _override(cfg, env):
    """platform_packages → {package name: framework upstream release or None (overridden, unknown)}."""
    out = {}
    for item in multi(cfg.get(f"env:{env}", "platform_packages") or ""):
        name, _, spec = item.partition("@")
        name = name.strip().split("/")[-1]
        spec = spec.strip()
        if name not in embedded.FRAMEWORK_PACKAGE.values():
            continue
        ver = embedded.framework_version(spec)
        if not ver and spec:
            d = parse_dep(spec)
            repo = {"framework-arduinoespressif32": "arduino-esp32", "framework-espidf": "esp-idf"}[name]
            if d["owner"] == "espressif" and (d["name"] or "").lower() == repo:
                m = re.search(r"/releases/download/v?(\d+\.\d+\.\d+)/", d["uri"] or "")
                ver = d["version"] or (m.group(1) if m else None)
        out[name] = ver
    return out


def scan(ini_path):
    """One platformio.ini → dict(pkgs, extra_fixes, via, coverage, notes). Raises Unreadable."""
    cfg = parse_ini(ini_path)
    project = cfg.dir
    pkgs, extra, via, cov = {}, {}, {}, {}

    def component(key, version, envname, checked, how, chain=""):
        c = cov.setdefault((key, version), {"component": key, "version": version or "", "checked": checked,
                                            "how" if checked else "why": how, "via": [], "envs": []})
        if chain and chain not in c["via"]:
            c["via"].append(chain)
        if envname not in c["envs"]:
            c["envs"].append(envname)

    def upstream(up, version, envname, chain):
        u = embedded.UPSTREAM[up]
        pin = embedded.commit(up, version)
        if not pin:
            component(u["label"], version, envname, False, "release not in sieve's pinned commits", chain)
            return
        repo, sha = pin
        q = ("GIT", repo, "commit:" + sha)
        pkgs[q + (up, version)] = True
        if embedded.FIXES.get(up):
            extra[q] = embedded.fixes(up, version)
        via.setdefault(up, [])
        if chain not in via[up]:
            via[up].append(chain)
        how = "OSV git data (incomplete)" + (" + Mbed TLS advisories" if up == "mbedtls" else "")
        component(u["label"], version, envname, True, how, chain)

    for env in cfg.envs():
        label, pinned, why = _platform(cfg, env)
        frameworks = [x.strip().lower() for item in multi(cfg.get(f"env:{env}", "framework") or "")
                      for x in item.split(",") if x.strip()]
        over = _override(cfg, env)
        for fw in frameworks:
            pkgname = embedded.FRAMEWORK_PACKAGE.get(fw)
            if pkgname in over:
                rel = over[pkgname]
                src = f"platform_packages {pkgname}"
                if not rel:
                    component(fw, "", env, False, f"{src} is not an Espressif release sieve can read")
                    continue
            elif pinned and pkgname in pinned:
                rel, src = embedded.framework_version(pinned[pkgname]), label
            else:
                component(label or "platform", "", env, False, why or f"framework {fw} not in sieve's map")
                continue
            if fw == "arduino":
                idf = embedded.ARDUINO_ESP32.get(rel)
                chain = f"{src} → arduino-esp32 {rel}"
                if not idf:
                    component("arduino-esp32", rel, env, False, "release not in sieve's map", chain)
                    continue
            else:
                idf, chain = rel, src
            chain += f" → ESP-IDF {idf}"
            component("ESP-IDF", idf, env, False, "Espressif's own advisories are not in OSV", chain)
            bundled = embedded.ESP_IDF.get(idf)
            if bundled is None:
                component("ESP-IDF components", idf, env, False, "ESP-IDF release not in sieve's map", chain)
                continue
            if bundled.get("mbedtls"):
                upstream("mbedtls", bundled["mbedtls"], env, chain + f" → mbedTLS {bundled['mbedtls']}")
            if bundled.get("lwip"):
                component("lwIP", bundled["lwip"], env, False, "OSV has no git data for lwIP releases",
                          chain + f" → lwIP {bundled['lwip']}")
        if not frameworks and label:
            component(label, "", env, False, "no framework set")

        # libraries: declared, then what .pio says was installed (resolved beats declared, transitive added)
        declared = [parse_dep(x) for x in multi(cfg.get(f"env:{env}", "lib_deps") or "")]
        libs = {(d["name"] or "").lower(): dict(d, source="platformio.ini") for d in declared if d["name"]}
        for lib in installed(project, env):
            k = lib["name"].lower()
            d = libs.get(k) or {"kind": "registry", "owner": None, "name": lib["name"], "version": None,
                                "ref": None, "source": "installed (pulled in by another library)"}
            # a git or URL dependency keeps its declared tag: a checkout's library.json says whatever the branch
            # says (M5Cardputer's 1.2.0 tag says 1.1.1), and .piopm only adds +sha.<commit> to that
            if d["kind"] == "registry":
                d = dict(d, owner=d["owner"] or lib["owner"], version=lib["version"] or d["version"],
                         source=f".pio/libdeps ({lib['source']})" if lib["source"] else d["source"])
            libs[k] = d
            for dep in lib["deps"]:
                libs.setdefault((dep["name"] or "").lower(), dict(dep, source=f"required by {lib['name']}"))
        for k, d in sorted(libs.items()):
            if not k:
                continue
            name, ver = d["name"], d.get("version")
            if d["kind"] == "local":
                component(name, "", env, False, "local library")
                continue
            m = embedded.LIBS.get(f"{(d.get('owner') or '').lower()}/{k}")
            if not m:
                hit = [v for key, v in embedded.LIBS.items() if key.split("/", 1)[1] == k]
                m = hit[0] if len(hit) == 1 and not d.get("owner") and d["kind"] == "registry" else None
            if not m:
                component(name, ver or "", env, False, "no upstream mapping" if d["kind"] == "registry"
                          else f"{d['kind']} dependency, no upstream mapping")
                continue
            if not ver:
                component(name, "", env, False, "version not pinned and not installed" if d["kind"] == "registry"
                          else "git branch or commit, not a release tag")
                continue
            up = m["versions"].get(ver)
            if not up:
                component(name, ver, env, False, "release not in sieve's map")
                continue
            owner = d.get("owner") or "?"
            upstream(m["upstream"], up, env, f"{owner}/{name}@{ver} → {embedded.UPSTREAM[m['upstream']]['label']} {up}")

    coverage = []
    for c in cov.values():
        c["via"] = "; ".join(c["via"])
        if not c["via"]:
            del c["via"]
        coverage.append(c)
    checked = [c for c in coverage if c["checked"]]
    unchecked = [c for c in coverage if not c["checked"]]

    def names(cs):
        return ", ".join(f"{c['component']} {c['version']}".strip() for c in cs)
    notes = []
    if checked or unchecked:
        n = f"{len(checked)} checked via upstream ({names(checked)}; OSV git data, incomplete)" if checked \
            else "0 checked"
        notes.append(n + (f", {len(unchecked)} not checked ({names(unchecked)})" if unchecked else ""))
    if any(c["component"] == "mbedTLS" for c in checked):
        notes.append("Espressif's mbedTLS fork carries backports, so an mbedTLS finding may already be fixed there")
    notes += cfg.notes
    return {"pkgs": sorted(pkgs), "extra_fixes": extra, "via": {k: "; ".join(v) for k, v in via.items()},
            "coverage": coverage, "notes": notes}
