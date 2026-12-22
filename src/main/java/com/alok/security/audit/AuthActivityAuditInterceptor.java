package com.alok.security.audit;

import com.alok.home.commons.audit.client.AuditEventClient;
import com.alok.home.commons.audit.model.AuditEventCategory;
import com.alok.home.commons.audit.model.AuditEventRequest;
import com.alok.home.commons.audit.model.AuditOutcome;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
public class AuthActivityAuditInterceptor implements HandlerInterceptor {

    public static final String ACTOR_ATTRIBUTE = AuthActivityAuditInterceptor.class.getName() + ".actor";
    private static final String ACTIVITY_ATTRIBUTE = AuthActivityAuditInterceptor.class.getName() + ".activity";

    private final AuditEventClient auditEventClient;

    public AuthActivityAuditInterceptor(AuditEventClient auditEventClient) {
        this.auditEventClient = auditEventClient;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        Activity activity = findActivity(request);
        if (activity != null) {
            request.setAttribute(ACTIVITY_ATTRIBUTE, activity);
        }
        return true;
    }

    @Override
    public void afterCompletion(
            HttpServletRequest request,
            HttpServletResponse response,
            Object handler,
            Exception exception
    ) {
        if (!(request.getAttribute(ACTIVITY_ATTRIBUTE) instanceof Activity activity)) {
            return;
        }

        int statusCode = response.getStatus();
        boolean success = exception == null && statusCode >= 200 && statusCode < 400;
        if (activity.failuresOnly() && success) {
            return;
        }
        if (exception != null && statusCode < 400) {
            statusCode = HttpServletResponse.SC_INTERNAL_SERVER_ERROR;
        }

        Object actorAttribute = request.getAttribute(ACTOR_ATTRIBUTE);
        String actor = actorAttribute instanceof String value && !value.isBlank() ? value : "anonymous";
        auditEventClient.record(new AuditEventRequest(
                actor,
                AuditEventCategory.LOGIN,
                "home-auth-service",
                activity.action(),
                request.getMethod(),
                request.getRequestURI(),
                success ? AuditOutcome.SUCCESS : AuditOutcome.FAILURE,
                statusCode
        ));
    }

    private Activity findActivity(HttpServletRequest request) {
        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            return null;
        }

        String path = request.getRequestURI();
        if (path.endsWith("/home/token/exchange")) {
            return new Activity("login", false);
        }
        if (path.endsWith("/home/token/logout")) {
            return new Activity("logout", false);
        }
        if (path.endsWith("/google/validate/id-token")) {
            return new Activity("google.login.validation", true);
        }
        return null;
    }

    private record Activity(String action, boolean failuresOnly) {
    }
}