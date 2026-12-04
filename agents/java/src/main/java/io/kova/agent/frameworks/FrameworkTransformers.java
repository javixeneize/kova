package io.kova.agent.frameworks;

import io.kova.agent.BootstrapInstaller;
import io.kova.agent.KovaBlockedException;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.implementation.bytecode.assign.Assigner;
import net.bytebuddy.matcher.ElementMatchers;

import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;

/**
 * Installs ByteBuddy bytecode transformers for Jakarta/Javax Servlet, Spring MVC/Boot,
 * Spring WebFlux, and startup route discovery.
 */
public final class FrameworkTransformers {
    private FrameworkTransformers() {}

    public static void install(Instrumentation inst) {
        if (inst == null) return;
        ClassFileLocator locator = BootstrapInstaller.adviceLocator();

        // 1. Jakarta & Javax HttpServlet.service(HttpServletRequest, HttpServletResponse)
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(
                        ElementMatchers.named("jakarta.servlet.http.HttpServlet")
                                .or(ElementMatchers.named("javax.servlet.http.HttpServlet")))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((builder, td, cl, mod, pd) -> builder
                        .visit(Advice.to(HttpServletServiceAdvice.class, locator)
                                .on(ElementMatchers.named("service")
                                        .and(ElementMatchers.takesArguments(2)))))
                .installOn(inst);

        // 2. HttpServletResponse redirect & cookie hooks
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(
                        ElementMatchers.named("jakarta.servlet.http.HttpServletResponse")
                                .or(ElementMatchers.named("javax.servlet.http.HttpServletResponse")))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((builder, td, cl, mod, pd) -> builder
                        .visit(Advice.to(SendRedirectAdvice.class, locator)
                                .on(ElementMatchers.named("sendRedirect").and(ElementMatchers.takesArguments(String.class))))
                        .visit(Advice.to(ResponseHeaderAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("addHeader", "setHeader")
                                        .and(ElementMatchers.takesArguments(String.class, String.class))))
                        .visit(Advice.to(AddCookieAdvice.class, locator)
                                .on(ElementMatchers.named("addCookie").and(ElementMatchers.takesArguments(1)))))
                .installOn(inst);

        // 3. Spring MVC DispatcherServlet & RequestMappingHandlerMapping
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.named("org.springframework.web.servlet.DispatcherServlet"))
                .transform((builder, td, cl, mod, pd) -> builder
                        .visit(Advice.to(SpringDispatchAdvice.class, locator)
                                .on(ElementMatchers.named("doDispatch").and(ElementMatchers.takesArguments(2))))
                        .visit(Advice.to(SpringProcessHandlerExceptionAdvice.class, locator)
                                .on(ElementMatchers.named("processHandlerException").and(ElementMatchers.takesArguments(4)))))
                .installOn(inst);

        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.named("org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping"))
                .transform((builder, td, cl, mod, pd) -> builder
                        .visit(Advice.to(SpringRoutesAdvice.class, locator)
                                .on(ElementMatchers.named("afterPropertiesSet").and(ElementMatchers.takesArguments(0)))))
                .installOn(inst);

        // 4. Spring WebFlux WebHandler.handle(ServerWebExchange)
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(ElementMatchers.named("org.springframework.web.server.WebHandler"))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((builder, td, cl, mod, pd) -> builder
                        .visit(Advice.to(WebFluxHandleAdvice.class, locator)
                                .on(ElementMatchers.named("handle").and(ElementMatchers.takesArguments(1)))))
                .installOn(inst);

        // 5. AWS Lambda RequestHandler.handleRequest(I, Context)
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(ElementMatchers.named("com.amazonaws.services.lambda.runtime.RequestHandler"))
                        .and(ElementMatchers.not(ElementMatchers.isInterface()))
                        .and(ElementMatchers.not(ElementMatchers.isAbstract())))
                .transform((builder, td, cl, mod, pd) -> builder
                        .visit(Advice.to(LambdaRequestHandlerAdvice.class, locator)
                                .on(ElementMatchers.named("handleRequest")
                                        .and(ElementMatchers.takesArguments(2))
                                        .and(ElementMatchers.not(ElementMatchers.isBridge()))
                                        .and(ElementMatchers.not(ElementMatchers.isSynthetic())))))
                .installOn(inst);
    }

    public static final class HttpServletServiceAdvice {
        @Advice.OnMethodEnter
        public static ContextHolder.Scope onEnter(@Advice.Argument(0) Object req,
                                                  @Advice.Argument(1) Object res) {
            if (ContextHolder.current() != null || !ServletSupport.shouldInspectRequest(req)) {
                return null;
            }
            RequestContext ctx = ServletSupport.buildContext(req, "servlet");
            ctx.getNotes().put("_ownHost", ServletSupport.getOwnHost(req));
            ctx.getNotes().put("_secure", ServletSupport.isSecure(req));
            return ContextHolder.enter(ctx, true);
        }

        @Advice.OnMethodExit(onThrowable = Throwable.class)
        public static void onExit(@Advice.Enter ContextHolder.Scope scope,
                                  @Advice.Argument(0) Object req,
                                  @Advice.Argument(1) Object res,
                                  @Advice.Thrown(readOnly = false) Throwable thrown) {
            RequestContext ctx = ContextHolder.current();
            try {
                if (ctx != null) {
                    ServletSupport.enrichFromSpringAttributes(ctx, req);
                }
                KovaBlockedException blocked = ServletSupport.findBlockedException(thrown);
                if (blocked != null || (ctx != null && ctx.getNotes().containsKey("blocked"))) {
                    ServletSupport.writeBlockedResponse(req, res);
                    thrown = null;
                }
            } finally {
                if (scope != null) {
                    scope.close();
                }
            }
        }
    }

    public static final class SendRedirectAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This Object res, @Advice.Argument(0) String location) {
            ServletSupport.checkSendRedirect(res, location);
        }
    }

    public static final class ResponseHeaderAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String name, @Advice.Argument(1) String value) {
            ServletSupport.checkResponseHeader(name, value);
        }
    }

    public static final class AddCookieAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) Object cookie) {
            ServletSupport.checkAddedCookie(cookie);
        }
    }

    public static final class SpringDispatchAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) Object req) {
            RequestContext ctx = ContextHolder.current();
            if (ctx != null) {
                ctx.setFramework("spring-boot");
                ServletSupport.enrichFromSpringAttributes(ctx, req);
            }
        }

        @Advice.OnMethodExit(onThrowable = Throwable.class)
        public static void onExit(@Advice.Argument(0) Object req,
                                  @Advice.Argument(1) Object res,
                                  @Advice.Thrown(readOnly = false) Throwable thrown) {
            RequestContext ctx = ContextHolder.current();
            if (ctx != null) {
                ServletSupport.enrichFromSpringAttributes(ctx, req);
            }
            KovaBlockedException blocked = ServletSupport.findBlockedException(thrown);
            if (blocked != null || (ctx != null && ctx.getNotes().containsKey("blocked"))) {
                ServletSupport.writeBlockedResponse(req, res);
                thrown = null;
            }
        }
    }

    public static final class SpringProcessHandlerExceptionAdvice {
        @Advice.OnMethodEnter(skipOn = Advice.OnNonDefaultValue.class)
        public static boolean onEnter(@Advice.Argument(0) Object req,
                                      @Advice.Argument(1) Object res,
                                      @Advice.Argument(3) Exception ex) {
            RequestContext ctx = ContextHolder.current();
            if (ServletSupport.findBlockedException(ex) != null
                    || (ctx != null && ctx.getNotes().containsKey("blocked"))) {
                ServletSupport.writeBlockedResponse(req, res);
                return true;
            }
            return false;
        }
    }

    public static final class SpringRoutesAdvice {
        @Advice.OnMethodExit
        public static void onExit(@Advice.This Object mapping) {
            RouteDiscoverer.reportSpringHandlerMapping(mapping);
        }
    }

    public static final class WebFluxHandleAdvice {
        @Advice.OnMethodEnter
        public static ContextHolder.Scope onEnter(@Advice.Argument(0) Object exchange) {
            if (ContextHolder.current() != null || !WebFluxSupport.shouldInspectExchange(exchange)) return null;
            RequestContext ctx = WebFluxSupport.buildContext(exchange);
            return ContextHolder.enter(ctx, true);
        }

        @Advice.OnMethodExit(onThrowable = Throwable.class)
        public static void onExit(@Advice.Enter ContextHolder.Scope scope,
                                  @Advice.Argument(0) Object exchange,
                                  @Advice.Thrown(readOnly = false) Throwable thrown) {
            RequestContext ctx = ContextHolder.current();
            try {
                KovaBlockedException blocked = ServletSupport.findBlockedException(thrown);
                if (blocked != null || (ctx != null && ctx.getNotes().containsKey("blocked"))) {
                    WebFluxSupport.writeBlockedResponse(exchange);
                    thrown = null;
                }
            } finally {
                if (scope != null) scope.close();
            }
        }
    }

    public static final class LambdaRequestHandlerAdvice {
        @Advice.OnMethodEnter
        public static LambdaSupport.InvocationState onEnter(@Advice.This Object handler,
                                                            @Advice.Argument(0) Object event) {
            return LambdaSupport.handleEnter(handler, event);
        }

        @Advice.OnMethodExit(onThrowable = Throwable.class)
        public static void onExit(@Advice.Enter LambdaSupport.InvocationState state,
                                  @Advice.Origin Method method,
                                  @Advice.Return(readOnly = false, typing = Assigner.Typing.DYNAMIC) Object result,
                                  @Advice.Thrown(readOnly = false) Throwable thrown) {
            if (state == null) return;
            boolean[] clearThrown = new boolean[]{false};
            result = LambdaSupport.handleExit(
                    state,
                    method != null ? method.getReturnType() : Object.class,
                    result,
                    thrown,
                    clearThrown);
            if (clearThrown[0]) {
                thrown = null;
            }
        }
    }
}
