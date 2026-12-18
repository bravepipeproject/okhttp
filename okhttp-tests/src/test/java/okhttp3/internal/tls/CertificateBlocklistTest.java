/*
 * Copyright (C) 2026 Square, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package okhttp3.internal.tls;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.internal.Util;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.tls.HandshakeCertificates;
import okhttp3.tls.HeldCertificate;
import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** CVE-2026-111943: compromised intermediates must be rejected on stale trust stores. */
public final class CertificateBlocklistTest {
  /** Subject: "CN=emSign Root TLS CA - G3, O=eMudhra Technologies Limited, C=IN". */
  private static final String ROOT_PEM = ""
      + "-----BEGIN CERTIFICATE-----\n"
      + "MIICKTCCAa+gAwIBAgIQDnYGcvFDRZ/I/gqwvAXjlDAKBggqhkjOPQQDAzBWMQsw\n"
      + "CQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl\n"
      + "ZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjQwMjA4MDgx\n"
      + "OTMyWhcNNDkwMjA3MDgxOTMyWjBWMQswCQYDVQQGEwJJTjElMCMGA1UECgwcZU11\n"
      + "ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRlZDEgMB4GA1UEAwwXZW1TaWduIFJvb3Qg\n"
      + "VExTIENBIC0gRzMwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAARfD9w/q1cWxL6D9bMG\n"
      + "H6CQ4u+gAV6GN9s+PwQx9Bl4hC+0iU8QOk8mWO/RwXQy10DCSxT8vSIJClHKp+Ao\n"
      + "4qJKdYeV0SwZ7LMQziyLfxIUOY6Grja/sQFwLKYf8EdDXAyjQjBAMB0GA1UdDgQW\n"
      + "BBThOqshfPHjTVSu1HK3/YtZQiCQVDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/\n"
      + "BAUwAwEB/zAKBggqhkjOPQQDAwNoADBlAjBhCFTkly7Yl7+s4hiw+k6ZJTXT2AiI\n"
      + "rvmsmfqPr5E7ecwXb6kXA5LTFd6rjwTuV3sCMQC9w6ZSbVq1mveMO6dKFziOzClT\n"
      + "KCT2RFT6yXtq6nzgRICgBmiXbJAXsmZ8yAwjyWc=\n"
      + "-----END CERTIFICATE-----\n";

  /**
   * Subject: "CN=EM OV TLS CA - G3C, O=eMudhra Inc, C=US". Its public key is one of the
   * compromised intermediates.
   */
  private static final String COMPROMISED_INTERMEDIATE_PEM = ""
      + "-----BEGIN CERTIFICATE-----\n"
      + "MIIDaDCCAu6gAwIBAgIPKWkmwiejoVJjkrGUgqUEMAoGCCqGSM49BAMDMFYxCzAJ\n"
      + "BgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk\n"
      + "MSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNTM3\n"
      + "NDFaFw00MDA0MjgxODMwMDBaMEAxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtlTXVk\n"
      + "aHJhIEluYzEbMBkGA1UEAwwSRU0gT1YgVExTIENBIC0gRzNDMHYwEAYHKoZIzj0C\n"
      + "AQYFK4EEACIDYgAEE4JRzVKskpjByKrZdzId65fnCb0LTKCspV3IrVHc/J0ViaFZ\n"
      + "fjpRIOHv1jHGPhg1ysrimGmmLhYx6KKBgatWYW3EXZGKvAnzqw5jz3kqpNztc4e+\n"
      + "N7ulaVSfHAKycO1no4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L\n"
      + "WUIgkFQwHQYDVR0OBBYEFDTq6gzryQra+dDF4u2beMmHnhtsMB0GA1UdJQQWMBQG\n"
      + "CCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow\n"
      + "KAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB\n"
      + "BAGDjiEBAm4wCAYGZ4EMAQICMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY\n"
      + "aHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw\n"
      + "b3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNT1ZUTFNDQUczQy5wN2MwNwYDVR0f\n"
      + "BDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j\n"
      + "cmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E\n"
      + "AwMDaAAwZQIxAMSZt2xsPeumRdeSMSQ3CbzIZeQ/q7GDCWfeE1Pq+mhgA6gRM44c\n"
      + "NVF3xJ+wsxJk+wIwFJbaDMokD8Ei6eNOiA8yUMYvfzQyngmrhZQMdPCK1SewrR79\n"
      + "4rSb9vGqxZzelQth\n"
      + "-----END CERTIFICATE-----\n";

  @Test public void compromisedCertificateIsBlocklisted() throws Exception {
    assertTrue(CertificateBlocklist.isBlocklisted(
        Collections.<Certificate>singletonList(certificate(COMPROMISED_INTERMEDIATE_PEM))));
  }

  @Test public void ordinaryCertificateIsNotBlocklisted() {
    X509Certificate certificate = new HeldCertificate.Builder().build().certificate();
    assertFalse(CertificateBlocklist.isBlocklisted(
        Collections.<Certificate>singletonList(certificate)));
  }

  @Test public void everyCertificateInTheChainIsChecked() throws Exception {
    Certificate trusted = new HeldCertificate.Builder().build().certificate();
    Certificate compromised = certificate(COMPROMISED_INTERMEDIATE_PEM);
    assertTrue(CertificateBlocklist.isBlocklisted(Arrays.asList(trusted, compromised)));
  }

  /**
   * The intermediate's private key was compromised (it is the EC private key {@code 4}), so an
   * attacker with a stale trust store could complete a TLS handshake. The connection must fail
   * after hostname verification, before any request is sent.
   */
  @Test public void compromisedIntermediateIsRejected() throws Exception {
    X509Certificate root = certificate(ROOT_PEM);
    X509Certificate intermediate = certificate(COMPROMISED_INTERMEDIATE_PEM);

    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
    parameters.init(new ECGenParameterSpec("secp384r1"));
    ECParameterSpec parameterSpec = parameters.getParameterSpec(ECParameterSpec.class);
    PrivateKey intermediatePrivateKey = KeyFactory.getInstance("EC")
        .generatePrivate(new ECPrivateKeySpec(BigInteger.valueOf(4), parameterSpec));
    HeldCertificate intermediateHeldCertificate =
        new HeldCertificate(new KeyPair(intermediate.getPublicKey(), intermediatePrivateKey),
            intermediate);

    HeldCertificate serverCertificate = new HeldCertificate.Builder()
        .signedBy(intermediateHeldCertificate)
        .addSubjectAlternativeName("localhost")
        .build();

    HandshakeCertificates serverCertificates = new HandshakeCertificates.Builder()
        .heldCertificate(serverCertificate, intermediate)
        .build();
    MockWebServer server = new MockWebServer();
    server.useHttps(serverCertificates.sslSocketFactory(), false);
    server.enqueue(new MockResponse().setBody("hello"));
    server.start();

    HandshakeCertificates clientCertificates = new HandshakeCertificates.Builder()
        .addTrustedCertificate(root)
        .addTrustedCertificate(intermediate)
        .build();
    OkHttpClient client = new OkHttpClient.Builder()
        .sslSocketFactory(
            clientCertificates.sslSocketFactory(), clientCertificates.trustManager())
        .build();
    try {
      client.newCall(new Request.Builder().url(server.url("/")).build()).execute();
      fail();
    } catch (IOException expected) {
      // A modern JDK or Conscrypt may reject the certificate itself. On a platform whose trust
      // store still contains it, OkHttp's blocklist must reject it instead.
      assertTrue(expected.toString(), expected instanceof SSLHandshakeException
          || expected instanceof SSLPeerUnverifiedException);
      if (expected instanceof SSLPeerUnverifiedException) {
        assertTrue(expected.getMessage(), expected.getMessage().contains("blocklisted"));
      }
    } finally {
      server.shutdown();
    }
    assertNull(server.takeRequest(100, TimeUnit.MILLISECONDS));
  }

  private X509Certificate certificate(String pem) throws Exception {
    return (X509Certificate) CertificateFactory.getInstance("X.509")
        .generateCertificate(new ByteArrayInputStream(pem.getBytes(Util.UTF_8)));
  }
}
