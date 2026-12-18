package com.eml.analyzer.security;

import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Central resource-management coordinator enforcing:
 * 1. Maximum concurrent email analyses (fair FIFO Semaphore with bounded acquisition timeout).
 * 2. Maximum concurrent multi-file batch analyses (fair FIFO Semaphore + per-batch wall-clock deadline).
 * 3. Bounded enrichment ThreadPoolExecutor (fixed max threads + bounded ArrayBlockingQueue + AbortPolicy).
 * 4. Per-operation lookup timeouts, total enrichment deadline, and cooperative Future.cancel(true) cleanup.
 * 5. Predictable two-phase shutdown (graceful drain followed by forced termination).
 */
@Component
public class AnalysisResourceCoordinator implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(AnalysisResourceCoordinator.class);

    public static final int DEFAULT_MAX_CONCURRENT_ANALYSES = 4;
    public static final int DEFAULT_MAX_CONCURRENT_BATCHES = 2;
    public static final long DEFAULT_ACQUIRE_TIMEOUT_MS = 5_000L;
    public static final int DEFAULT_CORE_POOL_SIZE = 4;
    public static final int DEFAULT_MAX_POOL_SIZE = 8;
    public static final int DEFAULT_QUEUE_CAPACITY = 64;
    public static final long DEFAULT_LOOKUP_TIMEOUT_MS = 4_000L;
    public static final long DEFAULT_TOTAL_ENRICHMENT_TIMEOUT_MS = 15_000L;
    public static final long DEFAULT_BATCH_TIMEOUT_MS = 60_000L;
    public static final long DEFAULT_SHUTDOWN_GRACE_MS = 2_000L;

    public static final int MAX_IP_LOOKUPS_PER_ANALYSIS = 25;
    public static final int MAX_LINK_LOOKUPS_PER_ANALYSIS = 10;
    public static final int MAX_ATTACHMENT_LOOKUPS_PER_ANALYSIS = 15;

    private final Semaphore analysisGate;
    private final Semaphore batchGate;
    private final long acquireTimeoutMs;
    private final long lookupTimeoutMs;
    private final long totalEnrichmentTimeoutMs;
    private final long batchTimeoutMs;
    private final long shutdownGraceMs;
    private final ThreadPoolExecutor lookupExecutor;
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);
    private final AtomicLong rejectedLookupCount = new AtomicLong(0);
    private final AtomicLong timedOutLookupCount = new AtomicLong(0);

    @Autowired
    public AnalysisResourceCoordinator(
            @Value("${app.analysis.max-concurrent:4}") int maxConcurrentAnalyses,
            @Value("${app.analysis.max-concurrent-batches:2}") int maxConcurrentBatches,
            @Value("${app.analysis.acquire-timeout-ms:5000}") long acquireTimeoutMs,
            @Value("${app.analysis.lookup-core-threads:4}") int corePoolSize,
            @Value("${app.analysis.lookup-max-threads:8}") int maxPoolSize,
            @Value("${app.analysis.lookup-queue-capacity:64}") int queueCapacity,
            @Value("${app.analysis.lookup-timeout-ms:4000}") long lookupTimeoutMs,
            @Value("${app.analysis.total-enrichment-timeout-ms:15000}") long totalEnrichmentTimeoutMs,
            @Value("${app.analysis.batch-timeout-ms:60000}") long batchTimeoutMs,
            @Value("${app.analysis.shutdown-grace-ms:2000}") long shutdownGraceMs
    ) {
        int safeConcurrent = Math.max(1, maxConcurrentAnalyses);
        int safeBatches = Math.max(1, maxConcurrentBatches);
        int safeCore = Math.max(1, corePoolSize);
        int safeMax = Math.max(safeCore, maxPoolSize);
        int safeQueue = Math.max(1, queueCapacity);

        this.analysisGate = new Semaphore(safeConcurrent, true);
        this.batchGate = new Semaphore(safeBatches, true);
        this.acquireTimeoutMs = Math.max(10L, acquireTimeoutMs);
        this.lookupTimeoutMs = Math.max(50L, lookupTimeoutMs);
        this.totalEnrichmentTimeoutMs = Math.max(this.lookupTimeoutMs, totalEnrichmentTimeoutMs);
        this.batchTimeoutMs = Math.max(500L, batchTimeoutMs);
        this.shutdownGraceMs = Math.max(50L, shutdownGraceMs);

        AtomicInteger threadSeq = new AtomicInteger(1);
        ThreadFactory factory = runnable -> {
            Thread t = new Thread(runnable, "eml-lookup-" + threadSeq.getAndIncrement());
            t.setDaemon(true);
            t.setUncaughtExceptionHandler((th, ex) ->
                    log.warn("Uncaught exception in {}: {}", th.getName(), ex.toString()));
            return t;
        };

        this.lookupExecutor = new ThreadPoolExecutor(
                safeCore,
                safeMax,
                30L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(safeQueue),
                factory,
                new ThreadPoolExecutor.AbortPolicy()
        );
        this.lookupExecutor.allowCoreThreadTimeOut(true);
    }

    public static AnalysisResourceCoordinator defaultCoordinator() {
        return new AnalysisResourceCoordinator(
                DEFAULT_MAX_CONCURRENT_ANALYSES,
                DEFAULT_MAX_CONCURRENT_BATCHES,
                DEFAULT_ACQUIRE_TIMEOUT_MS,
                DEFAULT_CORE_POOL_SIZE,
                DEFAULT_MAX_POOL_SIZE,
                DEFAULT_QUEUE_CAPACITY,
                DEFAULT_LOOKUP_TIMEOUT_MS,
                DEFAULT_TOTAL_ENRICHMENT_TIMEOUT_MS,
                DEFAULT_BATCH_TIMEOUT_MS,
                DEFAULT_SHUTDOWN_GRACE_MS
        );
    }

    /**
     * Acquires a single-analysis concurrency permit with bounded wait time and guarantees release.
     */
    public <T> T executeAnalysisBounded(Callable<T> task) {
        Objects.requireNonNull(task, "task");
        ensureActive();
        if (Thread.currentThread().isInterrupted()) {
            throw new ResourceLimitExceededException("Analysis cancelled before start (caller thread interrupted).");
        }
        boolean acquired;
        try {
            acquired = analysisGate.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new ResourceLimitExceededException("Analysis interrupted while waiting for an available execution slot.", ie);
        }
        if (!acquired) {
            log.warn("Rejected analysis request: maximum concurrent analyses reached (availablePermits=0, timeout={}ms)", acquireTimeoutMs);
            throw new ResourceLimitExceededException(
                    "Server is busy processing the maximum number of concurrent analyses. Please retry shortly.");
        }
        try {
            return task.call();
        } catch (RuntimeException re) {
            throw re;
        } catch (Exception ex) {
            throw new IllegalStateException("Analysis execution failed: " + ex.getMessage(), ex);
        } finally {
            analysisGate.release();
        }
    }

    /**
     * Acquires a batch-level concurrency permit so concurrent multi-file uploads cannot starve single-file triage.
     */
    public <T> T executeBatchBounded(Callable<T> batchTask) {
        Objects.requireNonNull(batchTask, "batchTask");
        ensureActive();
        boolean acquired;
        try {
            acquired = batchGate.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new ResourceLimitExceededException("Batch analysis interrupted while waiting for batch execution slot.", ie);
        }
        if (!acquired) {
            log.warn("Rejected batch upload: maximum concurrent batch analyses reached");
            throw new ResourceLimitExceededException(
                    "Maximum concurrent batch analyses reached. Wait for active batch jobs to finish.");
        }
        try {
            return batchTask.call();
        } catch (RuntimeException re) {
            throw re;
        } catch (Exception ex) {
            throw new IllegalStateException("Batch execution failed: " + ex.getMessage(), ex);
        } finally {
            batchGate.release();
        }
    }

    /**
     * Handle wrapping an underlying executor {@link Future} (for true thread interrupt cancellation)
     * paired with a fallback supplier used if the queue is saturated, timed out, or cancelled.
     */
    public static final class LookupHandle<T> {
        private final Future<T> future;
        private final T immediateValue;
        private final Supplier<T> timeoutOrCancelFallback;

        private LookupHandle(Future<T> future, T immediateValue, Supplier<T> timeoutOrCancelFallback) {
            this.future = future;
            this.immediateValue = immediateValue;
            this.timeoutOrCancelFallback = timeoutOrCancelFallback;
        }

        public static <T> LookupHandle<T> completed(T value) {
            return new LookupHandle<>(null, value, () -> value);
        }

        public void cancel() {
            if (future != null && !future.isDone()) {
                future.cancel(true);
            }
        }

        public boolean isDone() {
            return future == null || future.isDone();
        }
    }

    /**
     * Submits a bounded external lookup task. If the bounded queue is full or shutting down,
     * does NOT block the caller or grow an unbounded queue — logs saturation and returns
     * {@code saturationFallback} immediately.
     */
    public <T> LookupHandle<T> submitLookup(
            Callable<T> task,
            Supplier<T> saturationFallback,
            Supplier<T> timeoutFallback
    ) {
        Objects.requireNonNull(task, "task");
        Objects.requireNonNull(saturationFallback, "saturationFallback");
        Objects.requireNonNull(timeoutFallback, "timeoutFallback");

        if (shuttingDown.get() || lookupExecutor.isShutdown()) {
            return LookupHandle.completed(saturationFallback.get());
        }
        try {
            Future<T> future = lookupExecutor.submit(task);
            return new LookupHandle<>(future, null, timeoutFallback);
        } catch (RejectedExecutionException rex) {
            long count = rejectedLookupCount.incrementAndGet();
            log.warn("Lookup executor saturated (rejectedTotal={}, active={}, queued={}); degrading to fallback",
                    count, lookupExecutor.getActiveCount(), lookupExecutor.getQueue().size());
            return LookupHandle.completed(saturationFallback.get());
        }
    }

    /**
     * Awaits a submitted lookup up to both the per-operation timeout and the overall analysis deadline.
     * Cancels the underlying task with thread interruption ({@code Future.cancel(true)}) on timeout or interruption.
     */
    public <T> T awaitLookup(LookupHandle<T> handle, long analysisDeadlineNanos) {
        if (handle.future == null) {
            return handle.immediateValue;
        }
        if (Thread.currentThread().isInterrupted()) {
            handle.cancel();
            throw new ResourceLimitExceededException("Analysis cancelled due to thread interruption.");
        }
        long remainingDeadlineMs = TimeUnit.NANOSECONDS.toMillis(analysisDeadlineNanos - System.nanoTime());
        if (remainingDeadlineMs <= 0L) {
            handle.cancel();
            timedOutLookupCount.incrementAndGet();
            return handle.timeoutOrCancelFallback.get();
        }
        long waitMs = Math.min(lookupTimeoutMs, remainingDeadlineMs);
        try {
            return handle.future.get(waitMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException te) {
            handle.cancel();
            long count = timedOutLookupCount.incrementAndGet();
            log.debug("External lookup timed out after {} ms (timedOutTotal={}); task cancelled", waitMs, count);
            return handle.timeoutOrCancelFallback.get();
        } catch (CancellationException ce) {
            return handle.timeoutOrCancelFallback.get();
        } catch (InterruptedException ie) {
            handle.cancel();
            Thread.currentThread().interrupt();
            throw new ResourceLimitExceededException("Analysis interrupted while awaiting external enrichment.", ie);
        } catch (ExecutionException ee) {
            log.debug("External lookup threw exception: {}", ee.getCause() != null ? ee.getCause().toString() : ee.toString());
            return handle.timeoutOrCancelFallback.get();
        }
    }

    public static void cancelAll(List<? extends LookupHandle<?>> handles) {
        if (handles == null) return;
        for (LookupHandle<?> h : handles) {
            if (h != null) {
                h.cancel();
            }
        }
    }

    public long newEnrichmentDeadlineNanos() {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(totalEnrichmentTimeoutMs);
    }

    public long newBatchDeadlineNanos() {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(batchTimeoutMs);
    }

    public void checkBatchBudget(long batchDeadlineNanos, int processedItems, int totalItems) {
        ensureActive();
        if (Thread.currentThread().isInterrupted()) {
            throw new ResourceLimitExceededException(
                    "Batch analysis cancelled due to thread interruption after " + processedItems + "/" + totalItems + " artifacts.");
        }
        if (System.nanoTime() > batchDeadlineNanos) {
            throw new ResourceLimitExceededException(
                    "Batch analysis exceeded maximum time budget (" + batchTimeoutMs + " ms) after "
                            + processedItems + "/" + totalItems + " artifacts.");
        }
    }

    public int getAvailableAnalysisPermits() {
        return analysisGate.availablePermits();
    }

    public long getRejectedLookupCount() {
        return rejectedLookupCount.get();
    }

    public long getTimedOutLookupCount() {
        return timedOutLookupCount.get();
    }

    public int getActiveLookupThreads() {
        return lookupExecutor.getActiveCount();
    }

    public int getQueuedLookupCount() {
        return lookupExecutor.getQueue().size();
    }

    public boolean isShutdown() {
        return shuttingDown.get() || lookupExecutor.isShutdown();
    }

    private void ensureActive() {
        if (shuttingDown.get() || lookupExecutor.isShutdown()) {
            throw new ResourceLimitExceededException("Analysis engine is shutting down and cannot accept new work.");
        }
    }

    @Override
    @PreDestroy
    public void close() {
        if (!shuttingDown.compareAndSet(false, true)) {
            return;
        }
        lookupExecutor.shutdown();
        try {
            if (!lookupExecutor.awaitTermination(shutdownGraceMs, TimeUnit.MILLISECONDS)) {
                List<Runnable> dropped = lookupExecutor.shutdownNow();
                log.info("Forced lookup executor termination after {} ms grace period (droppedQueuedTasks={})",
                        shutdownGraceMs, dropped.size());
                lookupExecutor.awaitTermination(500L, TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException ie) {
            lookupExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
