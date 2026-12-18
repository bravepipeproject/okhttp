/*
 * Copyright (C) 2019 Square, Inc.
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
package okhttp3.brotli;

import java.io.IOException;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okhttp3.internal.http.HttpHeaders;
import okio.BufferedSource;
import okio.GzipSource;
import okio.Okio;
import okio.Source;
import org.brotli.dec.BrotliInputStream;

/**
 * Transparent Brotli response support.
 *
 * <p>Adds {@code Accept-Encoding: br,gzip} to requests that don't already have an {@code
 * Accept-Encoding} header, then decompresses {@code Content-Encoding: br} and {@code
 * Content-Encoding: gzip} responses. This replaces the transparent gzip compression in {@link
 * okhttp3.internal.http.BridgeInterceptor}.
 *
 * <p>Decompression is bounded to defend against decompression bombs (CVE-2023-3782). Use {@link
 * #BrotliInterceptor(long)} to change the limit for large downloads.
 */
public final class BrotliInterceptor implements Interceptor {
  /**
   * The default maximum number of decompressed bytes, 10 MiB. Responses that expand beyond this
   * limit fail with an {@link IOException} instead of exhausting memory.
   */
  public static final long DEFAULT_MAX_EXPANDED_BYTES = 10L * 1024 * 1024;

  /** An interceptor with the default decompression limit. */
  public static final BrotliInterceptor INSTANCE =
      new BrotliInterceptor(DEFAULT_MAX_EXPANDED_BYTES);

  private static final String ACCEPT_ENCODING = "Accept-Encoding";
  private static final String ACCEPT_ENCODING_VALUE = "br,gzip";
  private static final String CONTENT_ENCODING = "Content-Encoding";
  private static final String CONTENT_LENGTH = "Content-Length";
  private static final String BROTLI = "br";
  private static final String GZIP = "gzip";

  private final long maxExpandedBytes;

  public BrotliInterceptor() {
    this(DEFAULT_MAX_EXPANDED_BYTES);
  }

  /**
   * @param maxExpandedBytes the maximum number of decompressed bytes to deliver for a single
   * response. Must be positive.
   */
  public BrotliInterceptor(long maxExpandedBytes) {
    if (maxExpandedBytes <= 0) {
      throw new IllegalArgumentException("maxExpandedBytes <= 0: " + maxExpandedBytes);
    }
    this.maxExpandedBytes = maxExpandedBytes;
  }

  @Override public Response intercept(Chain chain) throws IOException {
    Request request = chain.request();
    if (request.header(ACCEPT_ENCODING) != null) {
      return chain.proceed(request);
    }

    request = request.newBuilder().header(ACCEPT_ENCODING, ACCEPT_ENCODING_VALUE).build();
    Response response = chain.proceed(request);
    return uncompress(response);
  }

  Response uncompress(Response response) throws IOException {
    if (!HttpHeaders.hasBody(response)) {
      return response;
    }
    ResponseBody body = response.body();
    if (body == null) {
      return response;
    }
    String encoding = response.header(CONTENT_ENCODING);
    if (encoding == null) {
      return response;
    }

    Source decompressed;
    if (encoding.equalsIgnoreCase(BROTLI)) {
      decompressed = Okio.source(new BrotliInputStream(body.source().inputStream()));
    } else if (encoding.equalsIgnoreCase(GZIP)) {
      decompressed = new GzipSource(body.source());
    } else {
      return response;
    }

    BufferedSource source = Okio.buffer(new BoundedSource(decompressed, maxExpandedBytes));
    return response.newBuilder()
        .removeHeader(CONTENT_ENCODING)
        .removeHeader(CONTENT_LENGTH)
        .body(ResponseBody.create(body.contentType(), -1L, source))
        .build();
  }
}
