OkHttp Brotli Implementation
============================

This module is an implementation of [Brotli][1] compression.
It enables Brotli support in addition to transparent Gzip support,
provided `Accept-Encoding` is not set previously. Modern web servers
must choose to return Brotli responses. n.b. It is not used for
sending requests.

```java
OkHttpClient client = new OkHttpClient.Builder()
  .addInterceptor(BrotliInterceptor.INSTANCE)
  .build();
```

```groovy
implementation("com.github.evermind-zz.okhttp3:okhttp-brotli:3.12.13.1-unofficial")
```

Decompression is bounded to 10 MiB per response by default to defend against
decompression bombs (CVE-2023-3782). For large downloads, construct an
interceptor with a larger limit:

```java
OkHttpClient client = new OkHttpClient.Builder()
  .addInterceptor(new BrotliInterceptor(100L * 1024 * 1024))
  .build();
```

 [1]: https://github.com/google/brotli
