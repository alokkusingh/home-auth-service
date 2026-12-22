package com.alok.security.audit;

import com.alok.home.commons.audit.client.AuditEventClient;
import com.alok.home.commons.audit.model.AuditEventCategory;
import com.alok.home.commons.audit.model.AuditOutcome;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.servlet.HandlerMapping;

import java.util.List;

import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

class AuthSecurityFailureAuditFilterTest {

    private final AuditEventClient auditEventClient = mock(AuditEventClient.class);
    private final AuthSecurityFailureAuditFilter filter = new AuthSecurityFailureAuditFilter(auditEventClient);

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void recordsDeniedClientTokenGenerationBeforeMvc() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/home/auth/home/token/generate");
        MockHttpServletResponse response = new MockHttpServletResponse();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("client-id", "credentials", List.of()));

        filter.doFilter(request, response, (servletRequest, servletResponse) ->
                ((HttpServletResponse) servletResponse).setStatus(HttpServletResponse.SC_FORBIDDEN));

        verify(auditEventClient).record(argThat(event ->
                event.actor().equals("client-id")
                        && event.category() == AuditEventCategory.API_CALL
                        && event.action().equals("token.generate")
                        && event.outcome() == AuditOutcome.FAILURE
                        && event.statusCode() == HttpServletResponse.SC_FORBIDDEN));
    }

    @Test
    void doesNotDuplicateControllerFailureAudit() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/home/auth/home/token/generate");
        request.setAttribute(HandlerMapping.BEST_MATCHING_HANDLER_ATTRIBUTE, new Object());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (servletRequest, servletResponse) ->
                ((HttpServletResponse) servletResponse).setStatus(HttpServletResponse.SC_FORBIDDEN));

        verifyNoInteractions(auditEventClient);
    }
}