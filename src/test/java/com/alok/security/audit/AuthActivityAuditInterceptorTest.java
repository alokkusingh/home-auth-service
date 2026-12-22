package com.alok.security.audit;

import com.alok.home.commons.audit.client.AuditEventClient;
import com.alok.home.commons.audit.model.AuditEventCategory;
import com.alok.home.commons.audit.model.AuditOutcome;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.verify;

class AuthActivityAuditInterceptorTest {

    private final AuditEventClient auditEventClient = mock(AuditEventClient.class);
    private final AuthActivityAuditInterceptor interceptor = new AuthActivityAuditInterceptor(auditEventClient);

    @Test
    void recordsSuccessfulLoginWithValidatedUserIdentity() throws Exception {
        MockHttpServletRequest request = request("/home/auth/home/token/exchange");
        request.setAttribute(AuthActivityAuditInterceptor.ACTOR_ATTRIBUTE, "user@example.com");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(HttpServletResponse.SC_OK);

        interceptor.preHandle(request, response, new Object());
        interceptor.afterCompletion(request, response, new Object(), null);

        verify(auditEventClient).record(argThat(event ->
                event.actor().equals("user@example.com")
                        && event.category() == AuditEventCategory.LOGIN
                        && event.action().equals("login")
                        && event.outcome() == AuditOutcome.SUCCESS
                        && event.statusCode() == HttpServletResponse.SC_OK
                        && event.requestPath().equals("/home/auth/home/token/exchange")));
    }

    @Test
    void recordsFailedLoginWithoutTrustingAnUnvalidatedIdentity() throws Exception {
        MockHttpServletRequest request = request("/home/auth/home/token/exchange");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);

        interceptor.preHandle(request, response, new Object());
        interceptor.afterCompletion(request, response, new Object(), null);

        verify(auditEventClient).record(argThat(event ->
                event.actor().equals("anonymous")
                        && event.action().equals("login")
                        && event.outcome() == AuditOutcome.FAILURE
                        && event.statusCode() == HttpServletResponse.SC_UNAUTHORIZED));
    }

    @Test
    void recordsSuccessfulLogout() throws Exception {
        MockHttpServletRequest request = request("/home/auth/home/token/logout");
        request.setAttribute(AuthActivityAuditInterceptor.ACTOR_ATTRIBUTE, "user@example.com");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(HttpServletResponse.SC_OK);

        interceptor.preHandle(request, response, new Object());
        interceptor.afterCompletion(request, response, new Object(), null);

        verify(auditEventClient).record(argThat(event ->
                event.action().equals("logout")
                        && event.outcome() == AuditOutcome.SUCCESS
                        && event.actor().equals("user@example.com")));
    }

    @Test
    void recordsFailedGoogleValidationButDoesNotDoubleCountSuccessfulPrevalidation() throws Exception {
        MockHttpServletRequest request = request("/home/auth/google/validate/id-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);

        interceptor.preHandle(request, response, new Object());
        interceptor.afterCompletion(request, response, new Object(), null);

        verify(auditEventClient).record(argThat(event ->
                event.action().equals("google.login.validation")
                        && event.outcome() == AuditOutcome.FAILURE));

        clearInvocations(auditEventClient);
        MockHttpServletRequest successfulRequest = request("/home/auth/google/validate/id-token");
        MockHttpServletResponse successfulResponse = new MockHttpServletResponse();
        interceptor.preHandle(successfulRequest, successfulResponse, new Object());
        interceptor.afterCompletion(successfulRequest, successfulResponse, new Object(), null);
        verify(auditEventClient, never()).record(argThat(event -> event.action().equals("google.login.validation")));
    }

    @Test
    void recordsExceptionAsServerFailureWhenResponseStatusWasNotSet() throws Exception {
        MockHttpServletRequest request = request("/home/auth/home/token/logout");
        MockHttpServletResponse response = new MockHttpServletResponse();

        interceptor.preHandle(request, response, new Object());
        interceptor.afterCompletion(request, response, new Object(), new IllegalStateException("test"));

        verify(auditEventClient).record(argThat(event ->
                event.outcome() == AuditOutcome.FAILURE
                        && event.statusCode() == HttpServletResponse.SC_INTERNAL_SERVER_ERROR));
        assertEquals("/home/auth/home/token/logout", request.getRequestURI());
    }

    private MockHttpServletRequest request(String uri) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
        return request;
    }
}