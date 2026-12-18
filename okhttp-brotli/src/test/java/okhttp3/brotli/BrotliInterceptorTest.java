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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.zip.GZIPOutputStream;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okio.Buffer;
import okio.ByteString;
import org.junit.Rule;
import org.junit.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public final class BrotliInterceptorTest {
  /**
   * A Brotli-compressed JSON document. It expands to more than 100 bytes, which is useful for
   * exercising the decompression limit without shipping a real compression bomb.
   */
  private static final String BROTLI_HEX =
      "1bce00009c05ceb9f028d14e416230f718960a537b0922d2f7b6adef56532c08dff44551516690131494db"
          + "6021c7e3616c82c1bc2416abb919aaa06e8d30d82cc2981c2f5c900bfb8ee29d5c03deb1c0dacff80e"
          + "abe82ba64ed250a497162006824684db917963ecebe041b352a3e62d629cc97b95cac24265b175171e"
          + "5cb384cd0912aeb5b5dd9555f2dd1a9b20688201";

  @Rule public final MockWebServer server = new MockWebServer();

  @Test public void uncompressBrotli() throws Exception {
    Response response = response("https://httpbin.org/brotli", ByteString.decodeHex(BROTLI_HEX),
        "Content-Encoding", "br");

    Response uncompressed = BrotliInterceptor.INSTANCE.uncompress(response);

    String text = uncompressed.body().string();
    assertTrue(text, text.contains("\"brotli\": true,"));
    assertTrue(text, text.contains("\"Accept-Encoding\": \"br\""));
    assertNull(uncompressed.header("Content-Encoding"));
    assertNull(uncompressed.header("Content-Length"));
  }

  @Test public void uncompressGzip() throws Exception {
    Response response = response("https://httpbin.org/gzip", ByteString.of(gzip("hello, gzip")),
        "Content-Encoding", "gzip");

    Response uncompressed = BrotliInterceptor.INSTANCE.uncompress(response);

    assertEquals("hello, gzip", uncompressed.body().string());
    assertNull(uncompressed.header("Content-Encoding"));
  }

  @Test public void noContentEncodingLeavesBodyAlone() throws Exception {
    Response response = response("https://httpbin.org/brotli", ByteString.encodeUtf8("XXXX"));

    Response same = BrotliInterceptor.INSTANCE.uncompress(response);

    assertEquals("XXXX", same.body().string());
  }

  @Test public void unknownContentEncodingLeavesBodyAlone() throws Exception {
    Response response =
        response("https://httpbin.org/brotli", ByteString.encodeUtf8("XXXX"), "Content-Encoding",
            "deflate");

    Response same = BrotliInterceptor.INSTANCE.uncompress(response);

    assertEquals("XXXX", same.body().string());
  }

  @Test public void malformedBrotliFailsWithIoException() throws Exception {
    Response response = response("https://httpbin.org/brotli", ByteString.decodeHex("bb919aaa06e8"),
        "Content-Encoding", "br");

    try {
      BrotliInterceptor.INSTANCE.uncompress(response).body().string();
      fail("expected uncompress error");
    } catch (IOException expected) {
      assertEquals("Brotli stream decoding failed", expected.getMessage());
    }
  }

  @Test public void brotliExpansionIsBounded() throws Exception {
    // The fixture expands to well over 10 bytes.
    Response response = response("https://httpbin.org/brotli", ByteString.decodeHex(BROTLI_HEX),
        "Content-Encoding", "br");

    try {
      new BrotliInterceptor(10).uncompress(response).body().string();
      fail("expected decompression limit error");
    } catch (IOException expected) {
      assertTrue(expected.getMessage(), expected.getMessage().contains("exceeds 10 bytes"));
    }
  }

  @Test public void noContentResponseIsNotUncompressed() throws Exception {
    Response response =
        new Response.Builder()
            .request(new Request.Builder().url("https://httpbin.org/brotli").build())
            .protocol(Protocol.HTTP_2)
            .code(204)
            .message("No Content")
            .header("Content-Encoding", "br")
            .body(ResponseBody.create(MediaType.parse("text/plain"), ""))
            .build();

    Response same = BrotliInterceptor.INSTANCE.uncompress(response);

    assertEquals("", same.body().string());
  }

  @Test public void interceptorAddsAcceptEncodingAndDecompresses() throws Exception {
    server.enqueue(new MockResponse()
        .addHeader("Content-Encoding: br")
        .setBody(new Buffer().write(ByteString.decodeHex(BROTLI_HEX))));
    OkHttpClient client = new OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor.INSTANCE)
        .build();

    Response response = client.newCall(new Request.Builder().url(server.url("/")).build())
        .execute();

    assertTrue(response.body().string().contains("\"brotli\": true,"));
    assertEquals("br,gzip", server.takeRequest().getHeader("Accept-Encoding"));
  }

  @Test public void interceptorDoesNotOverrideAcceptEncoding() throws Exception {
    server.enqueue(new MockResponse().setBody("plain"));
    OkHttpClient client = new OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor.INSTANCE)
        .build();

    Response response = client.newCall(new Request.Builder()
        .url(server.url("/"))
        .header("Accept-Encoding", "identity")
        .build()).execute();

    assertEquals("plain", response.body().string());
    assertEquals("identity", server.takeRequest().getHeader("Accept-Encoding"));
  }

  private static Response response(String url, ByteString body, String... headers) {
    Response.Builder builder = new Response.Builder()
        .request(new Request.Builder().url(url).build())
        .protocol(Protocol.HTTP_2)
        .code(200)
        .message("OK")
        .body(ResponseBody.create(MediaType.parse("text/plain"), body));
    for (int i = 0; i < headers.length; i += 2) {
      builder.header(headers[i], headers[i + 1]);
    }
    return builder.build();
  }

  private static byte[] gzip(String text) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    GZIPOutputStream gzip = new GZIPOutputStream(out);
    gzip.write(text.getBytes(UTF_8));
    gzip.close();
    return out.toByteArray();
  }
}
