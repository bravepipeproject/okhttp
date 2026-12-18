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

## Coordinates

This fork is published as `com.github.evermind-zz.okhttp3`, version
`3.12.13.1-unofficial`. The Java packages remain `okhttp3.*`; only the Maven
coordinates differ from upstream. Artifacts are served from
[bravepipeproject/maven-repo](https://github.com/bravepipeproject/maven-repo):

```groovy
repositories {
  maven { url "https://raw.githubusercontent.com/bravepipeproject/maven-repo/master/repository" }
}
dependencies {
  implementation "com.github.evermind-zz.okhttp3:okhttp:3.12.13.1-unofficial"
}
```

## Backported fixes

| CVE | Upstream advisory | Affected component | Status |
| --- | --- | --- | --- |
| CVE-2021-0341 | GHSA-3cqm-mf7h-prrj | `OkHostnameVerifier` | Fixed. Upstream fix in 4.9.2 (`f574ea2f5`), ported from Kotlin to the 3.12 Java implementation. |
| CVE-2023-0833 | GHSA-8fhc-q55v-jvx2 | `Headers` | Fixed. Upstream fix in 4.9.2 (`1fd7c0afd`), backported: sensitive header values are redacted from `toString()` and exception messages. |
| CVE-2023-3635 | GHSA-w33c-445m-f8w7 | Okio `GzipSource` | Fixed by upgrading Okio from 1.15.0 to 1.17.6, the patched 1.x release. |
| CVE-2026-129482 | Certificate pinning bypass via trailing-dot hostnames | `CertificatePinner` | Fixed. Upstream fix `30aa58976` (after 5.5.1), backported to the 3.12 pin matcher. |
| CVE-2026-111943 | Compromised emSign intermediate certificates | `CertificateBlocklist` | Fixed. Upstream fix `fb34d4da7`, backported: certificates with known-compromised public keys are rejected after hostname verification. Important on KitKat, whose trust store is frozen. |
| CVE-2023-3782 | OkHttp Brotli decompression bomb | `okhttp-brotli` | Mitigated. Upstream has no fix (issue 7738; the limit was reverted in PR 8229). The backported `okhttp-brotli` module bounds decompression (10 MiB by default, configurable). |
| CVE-2026-111497 | Brotli decoder out-of-bounds write (Google Brotli C 1.0.3-1.2.0) | `org.brotli:dec` | Not applicable as a memory-safety issue: `org.brotli:dec:0.1.2` is a pure-Java decoder, so out-of-bounds access raises `ArrayIndexOutOfBoundsException` instead of corrupting memory. The interceptor converts decoder runtime exceptions to `IOException` and bounds output. |
| CVE-2020-8927 | Brotli C decoder heap overflow before 1.0.9 | `org.brotli:dec` | Not applicable to the pure-Java decoder for the same reason. Bounded output limits the practical impact. |

## Hardening backports without a CVE

These are security-relevant fixes upstream made after 3.14.9:

* **HPACK integer overflow** (`b938a8c60`): a crafted HTTP/2 integer could
  wrap to a negative or small positive value, bypassing header index checks
  or turning a string length into a huge allocation.
* **HTTP/2 header list limit** (`332f403e5`, `86597b30e`): the accumulated
  header list is capped at 256 KiB, including the RFC 9113 per-entry
  overhead, before strings are read into memory.
* **HTTP/2 SETTINGS are unsigned** (`73472975c`): values like `0xffffffff`
  became `-1` and slipped past range checks into flow-control state.
* **Proxy CONNECT retry limit** (`1cc1d53fd`): a proxy that keeps answering
  407 without `Connection: close` can no longer trap the tunnel loop.
* **CR and LF in quoted MediaType parameters** (`adb7f2a50`): these could
  smuggle content into anything that re-serializes a media type.

## Additional upstream fixes

These are not security advisories, but they fix crashes, hangs or resource
leaks that matter on long-lived 3.12 deployments:

* Dispatcher quadratic call promotion (`56f55d991`).
* WebSocket connection leaks (`b4fef0f1b`, `ea957f605`).
* HTTP/2 cancellation race, volatile stream and `TE: trailers`
  (`371b9f83d`, `78a52d05c`, `1b6e9ff30`).
* `Response.peekBody()` consumed the response (`40c0c47bf`).
* IPv4-mapped IPv6 crash (`8c2a4cfff`).
* Android TLS `IllegalArgumentException` (`fd6a77e9e`).
* Public Suffix List refresh (`6c44dd817`).

Some later fixes were already present in 3.12.13 (late-cancel response
closing, degraded-ping crash handling, atomic SETTINGS, incoming-byte leak on
close, multipart non-ASCII filenames, HTTP/2 ping health checks). Others don't
map to 3.12's architecture (`ExchangeFinder`/`Transmitter` route locking and
the Exchange-based WebSocket fix), and `Throwable.addSuppressed` was left out
because the build checks Java 6 API signatures.

## Reviewed and not applicable

* **Unpaired UTF-16 surrogates in hostnames** (`14b1a9cd9`): the 3.12
  `isAscii` already walks characters instead of counting UTF-8 bytes, so
  surrogates are rejected.
* **IP canonicalization in `verifyIpAddress`** (`f258f7a14`): 3.12 compares
  the subject alternative name text case-insensitively; it has no
  canonicalization step that can return null.
* **Redirect scheme change connection reuse** (`c5000e603`): `Address`
  equality already distinguishes http from https through the SSL socket
  factory.
* **DNS message infinite loop** (`25724c182`): 3.12's `DnsRecordCodec` does
  not follow compression pointers, so it has no loop to exploit.
* **BasicCertificateChainCleaner max intermediates** (`a867b5c4b`): 3.12's
  cleaner is already bounded by `MAX_SIGNERS = 9`; the extra
  `basicConstraints` check is defense in depth that was not backported.
* **Global BouncyCastle provider install in HeldCertificate** (`6aae409a3`):
  `okhttp-tls` is a development/test utility and the provider install is a
  global side effect, but it is not a remote exposure.
* **HTTP/2 Rapid Reset**: upstream has no client-side fix; the attack
  targets servers.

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
