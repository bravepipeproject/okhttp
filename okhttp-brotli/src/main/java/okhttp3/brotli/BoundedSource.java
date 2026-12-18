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
package okhttp3.brotli;

import java.io.IOException;
import okio.Buffer;
import okio.ForwardingSource;
import okio.Source;

/**
 * A source that fails once it has delivered more than {@code maxBytes} from its delegate.
 *
 * <p>This bounds the damage a decompression bomb can do: a few kilobytes of compressed data can
 * expand into gigabytes. The limit applies to decompressed bytes handed to the caller, not to the
 * compressed bytes on the wire.
 */
final class BoundedSource extends ForwardingSource {
  private final Source delegate;
  private final long maxBytes;
  private long bytesRead;
  private boolean limitExceeded;

  BoundedSource(Source delegate, long maxBytes) {
    super(delegate);
    this.delegate = delegate;
    this.maxBytes = maxBytes;
  }

  @Override public long read(Buffer sink, long byteCount) throws IOException {
    if (limitExceeded) {
      throw limitExceededException();
    }

    long read;
    try {
      read = super.read(sink, byteCount);
    } catch (RuntimeException e) {
      // The pure-Java Brotli decoder reports some malformed streams with runtime exceptions.
      // Convert them so callers see ordinary I/O failures.
      throw new IOException("Brotli stream decoding failed", e);
    }

    if (read == -1) {
      return -1;
    }
    bytesRead += read;
    if (bytesRead > maxBytes) {
      limitExceeded = true;
      try {
        delegate.close();
      } catch (IOException ignored) {
      }
      throw limitExceededException();
    }
    return read;
  }

  private IOException limitExceededException() {
    return new IOException("Decompressed response exceeds " + maxBytes + " bytes");
  }
}
