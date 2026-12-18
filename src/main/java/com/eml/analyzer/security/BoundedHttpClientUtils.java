package com.eml.analyzer.security;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

/**
 * Memory-safe HTTP response body handler enforcing a strict byte ceiling on upstream API responses.
 * Aborts the HTTP stream immediately if total bytes exceed {@code maxBytes}.
 */
public final class BoundedHttpClientUtils {

    public static final int DEFAULT_MAX_API_RESPONSE_BYTES = 256 * 1024; // 256 KB

    private BoundedHttpClientUtils() {
    }

    public static HttpResponse.BodyHandler<String> boundedString(int maxBytes) {
        return responseInfo -> new BoundedStringSubscriber(maxBytes, StandardCharsets.UTF_8);
    }

    public static HttpResponse.BodyHandler<String> boundedString() {
        return boundedString(DEFAULT_MAX_API_RESPONSE_BYTES);
    }

    private static final class BoundedStringSubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final Charset charset;
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream(4096);
        private Flow.Subscription subscription;
        private int receivedBytes = 0;
        private boolean aborted = false;

        private BoundedStringSubscriber(int maxBytes, Charset charset) {
            this.maxBytes = maxBytes;
            this.charset = charset;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> item) {
            if (aborted) return;
            for (ByteBuffer bb : item) {
                int rem = bb.remaining();
                if (receivedBytes + rem > maxBytes) {
                    aborted = true;
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    result.completeExceptionally(new IOException(
                            "HTTP response body exceeded safety limit of " + maxBytes + " bytes."));
                    return;
                }
                byte[] chunk = new byte[rem];
                bb.get(chunk);
                buffer.write(chunk, 0, rem);
                receivedBytes += rem;
            }
        }

        @Override
        public void onError(Throwable throwable) {
            if (!aborted) {
                result.completeExceptionally(throwable);
            }
        }

        @Override
        public void onComplete() {
            if (!aborted) {
                result.complete(buffer.toString(charset));
            }
        }
    }
}
