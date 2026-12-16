# Changelog

## 0.7.0 (unreleased)

### ESP32 firmware dependencies (`sieve path` on `platformio.ini`)

- `sieve path` reads `platformio.ini`: `[env]` and `[env:NAME]`, `extends` (cycles cut), `${section.key}`,
  `${env:NAME.key}`, `${env.key}` and `${this.key}` interpolation, `extra_configs`, `platform`, `framework`,
  `platform_packages` overrides and every `lib_deps` form (registry, ranges, git and archive URLs, local paths).
  When the project has been built, `.pio/libdeps/<env>/` gives the installed versions (`.piopm`, then
  `library.json`, then `library.properties`) and adds libraries pulled in by other libraries. `.pio/` is no longer
  walked file by file.
- OSV has no PlatformIO ecosystem, so a hand-checked map (`sieve/embedded.py`) follows the build to the C code in
  it: espressif32 6.5.0-6.12.0 → arduino-esp32 / ESP-IDF → mbedTLS, and LibSSH-ESP32 5.5.0-5.10.0 → libssh. Those
  upstream releases are asked about by their tagged commit (`{"commit": sha}`). OSV's mbedTLS 2.28.x data is badly
  incomplete, so the Mbed TLS project's own advisories (2023-10 to 2026-11) are merged in as a curated table, the
  way Alpine's secdb is.
- Findings say how the library got into the build (`via`, e.g. `espressif32@6.7.0 → arduino-esp32 2.0.16 → ESP-IDF
  4.4.7 → mbedTLS 2.28.7`) and have the status `fixed upstream (check vendor release)` or `affected (upstream git;
  check vendor release)`: Espressif's mbedTLS fork carries backports, so a finding may already be fixed there.
- The target's notes and its new `coverage` list in `--json` name every component that was checked and every one
  that wasn't (ESP-IDF itself, lwIP, unmapped libraries, ranges, forks) with the reason. Unmapped libraries don't
  make the scan partial, so `--new` still saves a baseline.
- Privacy: only the upstream commits in sieve's own map are sent to OSV, never a repository URL or commit taken from
  the scanned project.
- `osv.match()` takes `extra_fixes=` for curated advisories OSV lacks.

## 0.6.0 (2026-10-15)

### Plain-text secrets (`sieve secrets`, and part of `host`, `all`, `remote`)

- Credentials in files (`.env`, compose files, `.netrc`, `.git-credentials`, `.pgpass`, `.npmrc`, `.pypirc`, cloud,
  docker and kube credentials, `password=` / `token:` lines in configs under `/etc`, `/opt`, `/srv`, `~/.config`),
  shell histories, and private keys without a passphrase.
- AI coding agents: secrets in Claude Code, Codex, Continue, OpenCode, Hermes, Gemini CLI, Goose and aider chat
  transcripts, and tokens written into agent or MCP server configs (`.mcp.json`, `~/.claude.json`, Cursor, Claude
  Desktop).
- Running containers: credentials in the environment (`docker inspect`), minus what the image itself sets.
- One row per file or container. Severity goes up when other users can read the file (its mode and every directory
  above it are checked). The secret never leaves the scan: rows carry the path, line, kinds, mode and an 8-hex HMAC
  fingerprint keyed by a random per-machine key, so `--new` and `diff` follow the same leak from run to run.
- `--no-secrets` skips it. `sieve secrets DIR ...` checks only those directories.
- EPSS is only downloaded when a scan has CVE findings.

## 0.5.0 (2026-10-15)

### Passwords (`sieve host`, `sieve remote`)

- New `SIEVE-*` exposure rows that need no CVE to be dangerous: board-image default passwords (Raspberry Pi OS,
  DietPi, Armbian, Orange Pi, BeagleBone, Ubuntu for Pi, Jetson and others), empty passwords, root password with ssh
  password login, `PermitEmptyPasswords`, DES/MD5 password hashes and an unlocked root. Defaults are hashed on the
  scanned machine with the account's own salt; only the matching image name leaves it, never a password or hash.
- sshd settings from `sshd -T` as root, else the config files (`Include` followed, stops at `Match`).
- Board model read from the device tree. 32-bit Raspberry Pi OS (`ID=raspbian`) is now scanned against Debian's feed
  instead of skipped.

### Small boards (`sieve devices`, alias `esp`)

- mDNS browse plus named hosts.
- ESPHome: firmware release checked against OSV (dashboard-only advisories dropped), API encryption, OTA password,
  web UI login, web OTA. Nothing is uploaded.
- WLED: version, chip and OTA lock. No advisory feed exists for WLED.
- Victron Venus OS: Remote Console login, Modbus TCP, plaintext MQTT on 1883.

## 0.4.0 (2026-10-12)

- `--new`: show only findings that are new since the last `--new` run of the same scan, plus what has gone (fixed or
  removed). The exit code follows the new findings only, for quiet daily cron jobs. One baseline per scan, next to the
  cache, or `--baseline FILE`. An incomplete scan keeps the old baseline and reports nothing as gone.
- `sieve diff OLD.json NEW.json`: the same comparison between two saved `--json` reports.

## 0.3.1 (2026-10-11)

- Published to PyPI as `sieve-scan` (`pipx install sieve-scan`); the command is still `sieve`. No code change.

## 0.3.0 (2026-10-11)

### Output

- `--sbom cyclonedx|spdx`: an SBOM (CycloneDX 1.6 or SPDX 2.3 JSON) of what a scan reads, for every target kind,
  without asking OSV anything. Package URLs carry `distro=`, `upstream=` and the rpm epoch the way syft writes them.
  `--with-vulns` adds the findings as CycloneDX `vulnerabilities` linked to their packages. Checked against the
  official schemas in the tests. Standard library only, and loaded only when asked for.

### Scanning

- `sieve sbom FILE ...`: scan SBOMs made by other tools (CycloneDX 1.4-1.6, SPDX 2.2/2.3 JSON) with the same OSV,
  KEV and EPSS ranking. OS package URLs go back through the same distro mapping a host scan uses. Components it
  can't check (no package URL, no version, a type OSV doesn't cover) are counted and mark the scan partial.

## 0.2.0 (2026-10-11)

### Scanning

- `sieve remote user@host`: scan another machine over ssh, covering what `sieve all` would there: dpkg, apk or rpm,
  Python outside the OS, global npm, and its running containers. Only python3 is needed on the other side: the
  standard-library collector is piped to `python3 -I -` (a new `host` mode for the machine itself), nothing is
  copied or written there, and rpm databases are read there so only the package list comes back. Local and remote
  host scans share one code path, so an unreadable rpm database is partial, never empty, either way. The in-use
  check runs on the remote machine (it reads that machine's `/proc`), with the same rules as a local scan. `--sudo`
  (`sudo -n`, never a password prompt), `--no-containers`, `--port`, `-i`, `--ssh-opt`; ssh runs in BatchMode with a
  connect timeout, and a failed run says why (no key auth, no python3, sudo wants a password). `--json`, `--sarif`
  and `--in-use-only` work with it.
- RPM distributions: AlmaLinux, Rocky Linux, RHEL (including UBI images) and openSUSE Leap and Tumbleweed, for
  host and container scans. The rpm database is read directly (SQLite, ndb and BerkeleyDB), so no `rpm` binary is
  needed; an unreadable database is reported, never treated as empty. On a live host with an unreadable database
  sieve falls back to `rpm -qa` when the binary is there.
- rpm version ordering (epoch, `~`, `^`, rpm's segment rules), checked against rpm's own test cases.
- RHSA/ALSA/RLSA/SUSE-SU errata are expanded into their CVEs and keep the distro's Critical/Important/Moderate/Low
  rating. AlmaLinux errata list their CVEs under `related`, which is now kept in the cache.
- rpm packages are queried under both their binary and source names, because Rocky indexes source packages while
  AlmaLinux and Red Hat index binaries.
- Fedora, CentOS Stream, Oracle Linux and Amazon Linux are read and counted, with a note that OSV has no feed for
  them.
- Python packages under `/usr/lib*/python3*` on rpm distributions are left to the rpm advisories, as dpkg-owned
  ones already were.
- Containers: the package count is installed packages, not OSV queries.
- `kernel`, `kernel-core`, `kernel-modules` and friends are skipped like `linux-image-*` unless `--kernel`.
- openSUSE "… on GA media" records whose title names a build at or below the installed one are ignored: one gave
  bash 5.3 on Tumbleweed a fixed version of 7.0 and flagged Shellshock.
- `sieve path DIR ...`: scan project directories: `package-lock.json` (v1-3), `yarn.lock` (classic and berry),
  `pnpm-lock.yaml` (v5, v6, v9, read without a YAML library), `node_modules` trees, `requirements*.txt` pins,
  `poetry.lock`, `uv.lock` and virtualenv `site-packages`. Lockfiles it can't read are reported, never silently empty.
- `sieve host` also reads global npm packages (`/usr/lib/node_modules`, `/usr/local/lib/node_modules`, an npmrc
  `prefix=`), without needing node. npm packages that dpkg installed, and those under `/usr/lib/node_modules` on rpm
  distributions (host and containers), are left to the distro's advisories.
- Known-malicious packages (OpenSSF `MAL-` ids, or advisories filed as CWE-506, in any ecosystem) are a new top tier
  above KEV: one finding per package with the duplicate records in `related`, no "fixed" version, never hidden by a
  filter, and exit code 1 like KEV.
- The advisory cache schema is now 4 (it keeps AlmaLinux `related` CVEs and the malicious flag), so the first scan
  after upgrading refetches advisories once.
- **In use**: every finding says whether its package's code is loaded in a running process right now (`yes`, `no`
  or `?`, from `/proc/<pid>/maps` traced back through dpkg/apk/rpm file lists and wheel `RECORD`s), with `↻` when an
  upgrade replaced the file but the old copy is still running. Loaded findings rank first within their tier;
  `--in-use-only` keeps just those. In the table, `--json` (`in_use`, `restart_needed`, per-target process
  coverage) and SARIF (`inUse`, `restartNeeded`). Containers get it from the collector, for every container of an
  image. Without root it reports how many processes it could read and never says `no`. rpm file lists come from
  the same rpmdb read as the package list.

### Verify

- `sieve verify`: has any installed file changed since its package manager put it there? Re-hashes files against
  the checksums already on disk: dpkg md5sums, the apk database (SHA-1), the rpm database's file digests (from the
  same header parse the CVE scan uses) and pip RECORD files (SHA-256). No binary, no download, no root for the host.
  `--root DIR`, `--containers [--host]` (running containers read in place, mount points skipped, absolute symlinks
  kept inside the container), `--packages`, `--include-config`, `--all-missing`, `--json`, `--sarif`.
- Security-critical paths (system binaries, PAM, sshd, sudo, libc, the loader) are marked ⚠ and are SARIF `error`.
- Skipped by design, the way the package managers themselves skip them: conffiles / `%config`, dpkg `path-exclude`,
  rpm files that were never installed or are marked `%verify(not md5)`, and Debian's `/usr`-merge diversions.
  Docs, man pages and translations deleted by minimal images are counted as trimmed, not listed.
- A changed pip file that matches another installed distribution's RECORD is reported as "now X's file" (two
  distributions sharing one folder, e.g. PyJWT and jwt).
- Exit code 1 when a file changed; missing files are reported but don't fail the run. npm is documented as
  uncheckable: it keeps no per-file checksums.

### Output

- Known-malicious findings show as `☠ MALWARE`; the table's first column is now `ALERT`. In `--json` each finding
  has `malicious` and the summary counts it; in `--sarif` they are `error` with a security-severity of 10.0 and a
  `malicious` tag.
- `--sarif`: SARIF 2.1.0 output for GitHub code scanning, validated against the OASIS schema; the Action's new
  `sarif` input writes it from the same scan and returns its path as the `sarif` output.

## 0.1.0 (2026-10-10)

First release, extracted from warden's vulnerability scanner.

### Scanning

- `sieve host`, `sieve containers`, `sieve all`: OS packages (dpkg, apk), Python, npm, Go and Rust (cargo-auditable)
  packages matched against OSV.dev, with Alpine secdb merged in.
- Debian and Alpine packages are queried by source package and reported by binary package; version comparisons
  follow dpkg, apk, semver and PEP 440 rules, and Debian fixes are taken only from your own release.
- DSA/DLA/USN notices are expanded into their CVEs when no per-CVE record covers them. OSV has only notices for
  older releases such as Debian 10 and 11, which warden's matcher skipped.
- Kernel packages are skipped unless `--kernel` is given.
- `sieve collector` and `sieve containers --from-tar` for scanning containers on another machine.
- `--root PATH` reads the host's packages from another directory, for scanning from inside a container.

### Ranking and output

- Ranking by CISA KEV, then EPSS >= 10% with a fix, then CRITICAL with a fix.
- `--json`, `--min-severity`, `--kev-only`, `--fixable-only`, `--cache`, `--no-epss`, `--kernel`, `--limit`,
  `--version`.
- Advisories cached in SQLite and refetched only when OSV's `modified` stamp changes; KEV and EPSS refreshed at
  most every 20 hours, falling back to the last copy.
- Exit code 1 when a known-exploited finding is reported, 2 when part of the scan failed.

### Packaging

- Composite GitHub Action (`uses: casareanderson/sieve@v1`) with a job-summary table and `findings`, `kev`,
  `fixable` and `report` outputs.
- Docker image `ghcr.io/casareanderson/sieve`, built from release tags.
- CI on Python 3.10 to 3.13, and a weekly live scan against OSV.dev, KEV and EPSS to catch upstream changes.
