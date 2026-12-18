Security Backports for OkHttp 3.12.x
====================================

This branch keeps the 3.12.x line (Android 4.4 "KitKat"/API 19 and Java 7)
usable on modern networks by backporting security fixes that upstream shipped
only in later, non-KitKat-compatible releases.

The baseline is `okhttp_3.12.x` at release 3.12.13 (parent-3.12.13).

Upstream stopped shipping 3.12.x in 2021: the only commits after 3.12.13 are
non-security fixes. Even 3.14.9, the last 3.x release, predates the 2021, 2023
and 2026 fixes and still depends on Okio 1.17.2. No maintained 3.12.x security
fork was found, so these backports live here.

## Backported fixes

| CVE | Upstream advisory | Affected component | Status |
| --- | --- | --- | --- |
| CVE-2021-0341 | GHSA-3cqm-mf7h-prrj | `OkHostnameVerifier` | Fixed. Upstream fix in 4.9.2 (`f574ea2f5`), ported from Kotlin to the 3.12 Java implementation. |
| CVE-2023-0833 | GHSA-8fhc-q55v-jvx2 | `Headers` | Fixed. Upstream fix in 4.9.2 (`1fd7c0afd`), backported: sensitive header values are redacted from `toString()` and exception messages. |
| CVE-2023-3635 | GHSA-w33c-445m-f8w7 | Okio `GzipSource` | Fixed by upgrading Okio from 1.15.0 to 1.17.6, the patched 1.x release. |
| CVE-2026-129482 | Certificate pinning bypass via trailing-dot hostnames | `CertificatePinner` | Fixed. Upstream fix `30aa58976` (after 5.5.1), backported to the 3.12 pin matcher. |
| CVE-2023-3782 | OkHttp Brotli decompression bomb | `okhttp-brotli` | Mitigated. Upstream has no fix (issue 7738; the limit was reverted in PR 8229). The backported `okhttp-brotli` module bounds decompression (10 MiB by default, configurable). |
| CVE-2026-111497 | Brotli decoder out-of-bounds write (Google Brotli C 1.0.3-1.2.0) | `org.brotli:dec` | Not applicable as a memory-safety issue: `org.brotli:dec:0.1.2` is a pure-Java decoder, so out-of-bounds access raises `ArrayIndexOutOfBoundsException` instead of corrupting memory. The interceptor converts decoder runtime exceptions to `IOException` and bounds output. |
| CVE-2020-8927 | Brotli C decoder heap overflow before 1.0.9 | `org.brotli:dec` | Not applicable to the pure-Java decoder for the same reason. Bounded output limits the practical impact. |

## Reviewed and not backported

* **CVE-2016-2402** (certificate pinning bypass): already fixed in 3.1.2, long
  before 3.12.13.
* **CVE-2018-20200** (pinning bypass by hooking the application's
  `SSLContext`): disputed by the maintainers, since an attacker who can hook
  the process can already read its memory. No code change is available.

## Residual risks

* Bounded Brotli decompression limits the size of the output, not the CPU time
  spent decoding a malicious stream.
* Pinning and hostname verification are only as strong as the platform trust
  store and the application's configuration.
* The 3.12.x line no longer receives upstream fixes; new advisories need to be
  evaluated and backported manually.

## Building

The 3.12.x build targets Java 7 and is happiest on a JDK 8. Install the modules
once with tests skipped, then run the suites:

```bash
mvn -B -pl okhttp-tests,okhttp-brotli -am install -DskipTests
mvn -B -pl okhttp-tests,okhttp-brotli test
```

`okhttp-tls`'s `HandshakeCertificatesTest` asserts against the machine's
platform trust store and can fail on hosts whose CA set differs from the one
the test expects; that failure is environmental.
