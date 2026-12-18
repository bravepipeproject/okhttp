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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import okhttp3.Handshake;
import okio.ByteString;

/**
 * Certificates that are no longer trustworthy, even if a platform trust store still contains them.
 *
 * <p>Old platforms, including Android 4.4, no longer receive trust store updates. This blocklist
 * rejects known-compromised intermediates independently of the platform trust store.
 *
 * <p>https://www.cve.org/CVERecord?id=CVE-2026-111943
 */
public final class CertificateBlocklist {
  private static final String SHA_256 = "SHA-256";

  /** SHA-256 of the SubjectPublicKeyInfo of each blocklisted certificate. */
  private static final Set<ByteString> BLOCKED_PUBLIC_KEY_SHA256S = new HashSet<>(Arrays.asList(
      ByteString.decodeHex("43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b"),
      ByteString.decodeHex("49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f"),
      ByteString.decodeHex("5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0"),
      ByteString.decodeHex("63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8"),
      ByteString.decodeHex("92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30"),
      ByteString.decodeHex("e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41"),
      ByteString.decodeHex("ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105"),
      ByteString.decodeHex("ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6")));

  private CertificateBlocklist() {
  }

  public static boolean isBlocklisted(Handshake handshake) {
    return isBlocklisted(handshake.peerCertificates());
  }

  static boolean isBlocklisted(List<Certificate> certificates) {
    for (Certificate certificate : certificates) {
      ByteString sha256 = sha256(certificate);
      if (sha256 != null && BLOCKED_PUBLIC_KEY_SHA256S.contains(sha256)) {
        return true;
      }
    }
    return false;
  }

  private static ByteString sha256(Certificate certificate) {
    try {
      MessageDigest digest = MessageDigest.getInstance(SHA_256);
      return ByteString.of(digest.digest(certificate.getPublicKey().getEncoded()));
    } catch (NoSuchAlgorithmException e) {
      // SHA-256 is required by every supported Java platform; treat as unidentifiable.
      return null;
    }
  }
}
