package com.alok.security.audit;

import com.alok.home.commons.audit.client.AuditEventClient;
import com.alok.home.commons.audit.model.AuditEventCategory;
import com.alok.home.commons.audit.model.AuditEventRequest;
import com.alok.home.commons.audit.model.AuditOutcome;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;

public class AuthSecurityFailureAuditFilter extends OncePerRequestFilter {

    private final AuditEventClient auditEventClient;

    public AuthSecurityFailureAuditFilter(AuditEventClient auditEventClient) {
        this.auditEventClient = auditEventClient;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        filterChain.doFilter(request, response);

        if (!"POST".equalsIgnoreCase(request.getMethod())
                || !request.getRequestURI().endsWith("/home/token/generate")
                || request.getAttribute(HandlerMapping.BEST_MATCHING_HANDLER_ATTRIBUTE) != null
                || (response.getStatus() != HttpServletResponse.SC_UNAUTHORIZED
                && response.getStatus() != HttpServletResponse.SC_FORBIDDEN)) {
            return;
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String actor = authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken)
                ? authentication.getName()
                : "anonymous";
        auditEventClient.record(new AuditEventRequest(
                actor,
                AuditEventCategory.API_CALL,
                "home-auth-service",
                "token.generate",
                request.getMethod(),
                request.getRequestURI(),
                AuditOutcome.FAILURE,
                response.getStatus()
        ));
    }
}