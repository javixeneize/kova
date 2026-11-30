package io.kova.agent.context;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * ThreadLocal request context holder with re-entrancy guard and async/Reactor context propagation.
 */
public final class ContextHolder {
    private static final ThreadLocal<State> HOLDER = new ThreadLocal<>();
    private static final List<Consumer<RequestContext>> END_LISTENERS = new CopyOnWriteArrayList<>();

    private ContextHolder() {}

    private static final class State {
        RequestContext ctx;
        int guardDepth;
    }

    public interface Scope extends AutoCloseable {
        @Override
        void close();
    }

    public static RequestContext current() {
        State st = HOLDER.get();
        return st == null ? null : st.ctx;
    }

    public static boolean isBusy() {
        State st = HOLDER.get();
        return st != null && st.guardDepth > 0;
    }

    public static void onRequestEnd(Consumer<RequestContext> listener) {
        if (listener != null && !END_LISTENERS.contains(listener)) {
            END_LISTENERS.add(listener);
        }
    }

    public static void finishContext(RequestContext ctx, boolean notify) {
        if (ctx == null || !ctx.markEnded() || !notify) return;
        for (Consumer<RequestContext> listener : END_LISTENERS) {
            try {
                listener.accept(ctx);
            } catch (Throwable ignored) {
                // Fail open
            }
        }
    }

    public static Scope enter(RequestContext ctx) {
        return enter(ctx, true);
    }

    public static Scope enter(RequestContext ctx, boolean notifyOnEnd) {
        State st = HOLDER.get();
        if (st == null) {
            st = new State();
            HOLDER.set(st);
        }
        final State state = st;
        final RequestContext previous = state.ctx;
        final boolean isOuter = (previous == null);
        state.ctx = ctx;

        return () -> {
            state.ctx = previous;
            if (state.ctx == null && state.guardDepth == 0) {
                HOLDER.remove();
            }
            if (isOuter && notifyOnEnd) {
                finishContext(ctx, true);
            }
        };
    }

    /**
     * Re-entrancy guard: marks the current thread busy so internal agent I/O never triggers sink hooks.
     */
    public static Scope guard() {
        State st = HOLDER.get();
        if (st == null) {
            st = new State();
            HOLDER.set(st);
        }
        final State state = st;
        state.guardDepth++;
        return () -> {
            state.guardDepth = Math.max(0, state.guardDepth - 1);
            if (state.ctx == null && state.guardDepth == 0) {
                HOLDER.remove();
            }
        };
    }

    /**
     * Captures the current RequestContext for propagation across ExecutorService, CompletableFuture,
     * and Project Reactor (Spring WebFlux) thread hops.
     */
    public static Snapshot capture() {
        return new Snapshot(current());
    }

    public static final class Snapshot {
        private final RequestContext captured;

        public Snapshot(RequestContext captured) {
            this.captured = captured;
        }

        public RequestContext getContext() {
            return captured;
        }

        public Scope attach() {
            if (captured == null) {
                return () -> {};
            }
            return enter(captured, false);
        }

        public Runnable wrap(Runnable task) {
            if (captured == null || task == null) return task;
            return () -> {
                try (Scope ignored = enter(captured, false)) {
                    task.run();
                }
            };
        }

        public <T> Callable<T> wrap(Callable<T> task) {
            if (captured == null || task == null) return task;
            return () -> {
                try (Scope ignored = enter(captured, false)) {
                    return task.call();
                }
            };
        }

        public <T> Supplier<T> wrapSupplier(Supplier<T> supplier) {
            if (captured == null || supplier == null) return supplier;
            return () -> {
                try (Scope ignored = enter(captured, false)) {
                    return supplier.get();
                }
            };
        }
    }

    public static void clearForTests() {
        HOLDER.remove();
    }
}
