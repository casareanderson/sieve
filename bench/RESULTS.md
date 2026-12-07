# sieve benchmark results

Generated 2026-12-07 17:10 UTC by [`bench/run.py`](run.py) on GitHub Actions (ubuntu26, 4 CPUs). This file is overwritten by the weekly [bench workflow](../.github/workflows/bench.yml); don't edit it by hand. Raw numbers: [`results.json`](results.json).

## Summary

- **8 images**, deliberately old, pinned by digest ([`images.txt`](images.txt)).
- **Distinct CVEs per image, summed:** sieve 841, trivy 1081, grype 1398, osv-scanner 961. More is not automatically better: tools differ in what they count (see *How to read this*).
- **CISA KEV:** 5 known-exploited (image, CVE) pairs found by at least one tool. Caught: sieve 3, trivy 3, grype 5, osv-scanner 3.
- **sieve missed** 775 (image, CVE) pairs that at least one other tool reported; 2 of them are in KEV and 45 more are rated CRITICAL by another tool (listed under *Where sieve misses*). sieve reported 2 that no other tool did.

## How to read this

- Findings are compared **by CVE id per image**, not by package: tools name packages differently (binary vs source package), so package-level matching would mostly measure naming. GHSA/PYSEC/Go ids are mapped to their CVE alias where the tool gives one; DSA/DLA/USN notices are expanded into the CVEs they bundle; ids with no CVE are compared as they are.
- Defaults differ and are kept as shipped: unfixed vulnerabilities are included by every tool here, but each tool applies its own distro triage (Debian *unimportant*, Ubuntu *negligible*, "won't fix", vendor not-affected statements). A CVE one tool reports and another doesn't is not automatically a miss; it can be a disagreement about whether it applies.
- "Critical" means at least one tool rated it CRITICAL; severities disagree between tools.
- trivy, grype and osv-scanner scan a `docker save` tar of each image; sieve scans a running container of the same image, which is how it is meant to be used. sieve's time is one run over all images, from a cold advisory cache. trivy's and grype's scan times exclude their database download, shown separately.
- The *likely reason* column only states a category the data supports (kernel package, a package type sieve does not read, or what an OSV.dev query for that package version returned at run time). Otherwise it says `unknown`.

## Tools

| tool | version | total scan time | peak memory | notes |
|---|---|---|---|---|
| sieve | 0.6.0 | 34s | 121 MB | queries OSV.dev online, cold cache; one run over all images |
| trivy | 0.74.0 | 3.4s | 366 MB | DB download 4.5s |
| grype | 0.119.0 | 14s | 333 MB | DB update 56s |
| osv-scanner | 2.6.0 | 31s | 903 MB | queries OSV.dev online, no local DB |

Peak memory is the largest per-image peak resident set size from `/usr/bin/time -v` (for sieve, the single run including its container collector).

## Per image

### debian-10.13-slim

`debian:10.13-slim@sha256:bb3dc79fddbca7e8903248ab916bb775c96ec61014b3d02b4f06043b604726dc` · sieve: debian 10, 84 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 4 | | | | 0/0 |
| trivy | 37 | 4 | 0 | 33 | 0/0 |
| grype | 75 | 4 | 0 | 71 | 0/0 |
| osv-scanner | 4 | 4 | 0 | 0 | 0/0 |

### debian-11.6-slim

`debian:11.6-slim@sha256:9404b05bd09b57c76eccc0c5505b3c88b5feccac808d9b193a4fbac87bb44745` · sieve: debian 11, 96 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 91 | | | | 1/1 |
| trivy | 329 | 91 | 0 | 238 | 1/1 |
| grype | 214 | 91 | 0 | 123 | 1/1 |
| osv-scanner | 96 | 91 | 0 | 5 | 1/1 |

Known-exploited CVEs found by any tool:

| CVE | package | sieve | trivy | grype | osv-scanner |
|---|---|---|---|---|---|
| CVE-2023-4911 | libc-bin, libc6 | ✔ | ✔ | ✔ | ✔ |

### debian-12.0-slim

`debian:12.0-slim@sha256:9bd077d2f77c754f4f7f5ee9e6ded9ff1dff92c6dce877754da21b917c122c77` · sieve: debian 12, 88 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 203 | | | | 1/1 |
| trivy | 221 | 202 | 1 | 19 | 1/1 |
| grype | 201 | 201 | 2 | 0 | 1/1 |
| osv-scanner | 207 | 203 | 0 | 4 | 1/1 |

Known-exploited CVEs found by any tool:

| CVE | package | sieve | trivy | grype | osv-scanner |
|---|---|---|---|---|---|
| CVE-2023-4911 | libc-bin, libc6 | ✔ | ✔ | ✔ | ✔ |

### ubuntu-focal-20220426

`ubuntu:focal-20220426@sha256:47f14534bda344d9fe6ffd6effb95eefe579f4be0d508b7445cf77f61a0e5724` · sieve: ubuntu 20.04, 92 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 67 | | | | 0/0 |
| trivy | 46 | 46 | 21 | 0 | 0/0 |
| grype | 199 | 61 | 6 | 138 | 0/0 |
| osv-scanner | 210 | 67 | 0 | 143 | 0/0 |

### ubuntu-jammy-20220801

`ubuntu:jammy-20220801@sha256:34fea4f31bf187bc915536831fd0afc9d214755bf700b5cdb1336c82516d154e` · sieve: ubuntu 22.04, 101 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 345 | | | | 1/1 |
| trivy | 274 | 274 | 71 | 0 | 1/1 |
| grype | 299 | 296 | 49 | 3 | 1/1 |
| osv-scanner | 355 | 345 | 0 | 10 | 1/1 |

Known-exploited CVEs found by any tool:

| CVE | package | sieve | trivy | grype | osv-scanner |
|---|---|---|---|---|---|
| CVE-2023-4911 | libc-bin, libc6 | ✔ | ✔ | ✔ | ✔ |

### alpine-3.18.0

`alpine:3.18.0@sha256:02bb6f428431fbc2809c5d1b41eab5a68350194fb508869a33cb1af4444c9b11` · sieve: alpine 3.18.0, 15 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 22 | | | | 0/0 |
| trivy | 22 | 22 | 0 | 0 | 0/0 |
| grype | 28 | 22 | 0 | 6 | 0/0 |
| osv-scanner | 22 | 22 | 0 | 0 | 0/0 |

### python-3.9.16-slim-buster

`python:3.9.16-slim-buster@sha256:83c6f59ca894629d710ea03243819b8af63e1b074c5a1bdc96f2b8694163e65f` · sieve: debian 10, 96 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 34 | | | | 0/0 |
| trivy | 79 | 34 | 0 | 45 | 0/0 |
| grype | 206 | 34 | 0 | 172 | 0/0 |
| osv-scanner | 37 | 34 | 0 | 3 | 0/0 |

### node-16.20.0-alpine3.17

`node:16.20.0-alpine3.17@sha256:01b4c77bab0eec8c12c15ca96d1da583ee61d3bd710432d6fa5d0bf9132ae5e0` · sieve: alpine 3.17.4, 222 packages

| tool | CVEs | in both (with sieve) | sieve only | this tool only | KEV caught |
|---|---|---|---|---|---|
| sieve | 75 | | | | 0/2 |
| trivy | 73 | 73 | 2 | 0 | 0/2 |
| grype | 176 | 73 | 2 | 103 | 2/2 |
| osv-scanner | 30 | 30 | 45 | 0 | 0/2 |

Known-exploited CVEs found by any tool:

| CVE | package | sieve | trivy | grype | osv-scanner |
|---|---|---|---|---|---|
| CVE-2023-44487 | node | ✘ | ✘ | ✔ | ✘ |
| CVE-2026-111497 | node | ✘ | ✘ | ✔ | ✘ |

## Where sieve misses

KEV and CRITICAL CVEs at least one other tool reported and sieve did not. *sieve saw package* means sieve reported some other CVE for the same package name in that image. *OSV lists it* is the result of querying OSV.dev for that package version during the run (`-` = not asked or the query failed).

| image | CVE | KEV | severity | package | found by | sieve saw package | OSV lists it | likely reason |
|---|---|---|---|---|---|---|---|---|
| node-16.20.0-alpine3.17 | CVE-2023-44487 | yes | HIGH | node | grype | no | - | package type sieve does not read (binary) |
| node-16.20.0-alpine3.17 | CVE-2026-111497 | yes | CRITICAL | node | grype | no | - | package type sieve does not read (binary) |
| debian-10.13-slim | CVE-2019-8457 |  | CRITICAL | libdb5.3 | trivy, grype | no | no | OSV does not list this CVE for db5.3 5.3.28+dfsg1-0.5 in Debian:10 (OSV coverage, import lag or distro triage) |
| debian-10.13-slim | CVE-2023-45853 |  | CRITICAL | zlib1g | trivy | no | no | OSV does not list this CVE for zlib 1:1.2.11.dfsg-1+deb10u2 in Debian:10 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2019-8457 |  | CRITICAL | libdb5.3 | trivy, grype | no | no | OSV does not list this CVE for db5.3 5.3.28+dfsg1-0.8 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2023-45853 |  | CRITICAL | zlib1g | trivy | no | no | OSV does not list this CVE for zlib 1:1.2.11.dfsg-2+deb11u2 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-12087 |  | CRITICAL | perl-base | trivy, grype | yes | no | OSV does not list this CVE for perl 5.32.1-4+deb11u2 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-13221 |  | CRITICAL | perl-base | trivy, grype | yes | no | OSV does not list this CVE for perl 5.32.1-4+deb11u2 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-42496 |  | CRITICAL | perl-base | trivy, grype | yes | no | OSV does not list this CVE for perl 5.32.1-4+deb11u2 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-5450 |  | CRITICAL | libc-bin, libc6 | trivy, grype | yes | no | OSV does not list this CVE for glibc 2.31-13+deb11u5 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-57433 |  | CRITICAL | perl-base | trivy, grype | yes | no | OSV does not list this CVE for perl 5.32.1-4+deb11u2 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-75803 |  | CRITICAL | libssl1.1 | trivy, grype | yes | no | OSV does not list this CVE for openssl 1.1.1n-0+deb11u4 in Debian:11 (OSV coverage, import lag or distro triage) |
| debian-11.6-slim | CVE-2026-8376 |  | CRITICAL | perl-base | trivy, grype | yes | no | OSV does not list this CVE for perl 5.32.1-4+deb11u2 in Debian:11 (OSV coverage, import lag or distro triage) |
| node-16.20.0-alpine3.17 | CVE-2022-48174 |  | CRITICAL | busybox, busybox-binsh, ssl_client | grype | yes | no | OSV does not list this CVE for busybox 1.35.0-r29 in Alpine:v3.17 (OSV coverage, import lag or distro triage) |
| node-16.20.0-alpine3.17 | CVE-2023-32002 |  | CRITICAL | node | grype | no | - | package type sieve does not read (binary) |
| node-16.20.0-alpine3.17 | CVE-2026-31789 |  | CRITICAL | libcrypto3, libssl3 | grype | yes | no | OSV does not list this CVE for openssl 3.0.9-r1 in Alpine:v3.17 (OSV coverage, import lag or distro triage) |
| node-16.20.0-alpine3.17 | CVE-2026-34182 |  | CRITICAL | libcrypto3, libssl3 | grype | yes | no | OSV does not list this CVE for openssl 3.0.9-r1 in Alpine:v3.17 (OSV coverage, import lag or distro triage) |
| node-16.20.0-alpine3.17 | CVE-2026-75803 |  | CRITICAL | libcrypto3, libssl3 | grype | yes | no | OSV does not list this CVE for openssl 3.0.9-r1 in Alpine:v3.17 (OSV coverage, import lag or distro triage) |
| python-3.9.16-slim-buster | CVE-2019-8457 |  | CRITICAL | libdb5.3 | trivy, grype | no | no | OSV does not list this CVE for db5.3 5.3.28+dfsg1-0.5 in Debian:10 (OSV coverage, import lag or distro triage) |
| python-3.9.16-slim-buster | CVE-2023-45853 |  | CRITICAL | zlib1g | trivy | no | no | OSV does not list this CVE for zlib 1:1.2.11.dfsg-1+deb10u2 in Debian:10 (OSV coverage, import lag or distro triage) |
| python-3.9.16-slim-buster | CVE-2024-4741 |  | CRITICAL | libssl1.1, openssl | trivy, grype | yes | no | OSV does not list this CVE for openssl 1.1.1n-0+deb10u4 in Debian:10 (OSV coverage, import lag or distro triage) |
| python-3.9.16-slim-buster | CVE-2025-4517 |  | CRITICAL | python | grype | no | - | package type sieve does not read (binary) |
| python-3.9.16-slim-buster | CVE-2026-115557 |  | CRITICAL | python | grype | no | - | package type sieve does not read (binary) |
| python-3.9.16-slim-buster | CVE-2026-19445 |  | CRITICAL | python | grype | no | - | package type sieve does not read (binary) |
| ubuntu-focal-20220426 | CVE-2011-10043 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2017-20230 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2019-1010022 |  | CRITICAL | libc-bin, libc6 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2021-33574 |  | CRITICAL | libc-bin, libc6 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2021-46848 |  | CRITICAL | libtasn1-6 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2025-13151 |  | CRITICAL | libtasn1-6 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2025-14831 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2025-69720 |  | CRITICAL | libncurses6, libncursesw6, libtinfo6 … | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2025-9820 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-12087 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-13221 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-33845 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-33846 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-3833 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-4176 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-42009 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-42010 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-42496 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-5260 |  | CRITICAL | libgnutls30 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-5450 |  | CRITICAL | libc-bin, libc6 | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-57432 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-57433 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |
| ubuntu-focal-20220426 | CVE-2026-8376 |  | CRITICAL | perl-base | grype, osv-scanner | yes | yes | unknown: OSV lists this CVE for the installed version, sieve did not report it |

---

KEV catalog version 2026.12.04 (1814 entries). Reproduce: run the bench workflow, or see the top of `bench/run.py`.
