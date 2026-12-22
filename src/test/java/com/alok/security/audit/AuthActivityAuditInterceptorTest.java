package com.alok.security.audit;

import com.alok.home.commons.audit.client.AuditEventClient;
import com.alok.home.commons.audit.model.AuditEventCategory;
import com.alok.home.commons.audit.model.AuditEventRequest;
import com.alok.home.commons.audit.model.AuditOutcome;
import jakarta.servlet.http.HttpServletResponse;
import org.mockito.ArgumentCaptor;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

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
    void recordsSuccessfulAndFailedGoogleValidationAsApiCalls() throws Exception {
        MockHttpServletRequest request = request("/home/auth/google/validate/id-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);

        interceptor.preHandle(request, response, new Object());
        interceptor.afterCompletion(request, response, new Object(), null);

        verify(auditEventClient).record(argThat(event ->
                event.category() == AuditEventCategory.API_CALL
                        && event.action().equals("google.login.validation")
                        && event.outcome() == AuditOutcome.FAILURE));

        clearInvocations(auditEventClient);
        MockHttpServletRequest successfulRequest = request("/home/auth/google/validate/id-token");
        MockHttpServletResponse successfulResponse = new MockHttpServletResponse();
        successfulResponse.setStatus(HttpServletResponse.SC_OK);
        interceptor.preHandle(successfulRequest, successfulResponse, new Object());
        interceptor.afterCompletion(successfulRequest, successfulResponse, new Object(), null);
        verify(auditEventClient).record(argThat(event ->
                event.category() == AuditEventCategory.API_CALL
                        && event.action().equals("google.login.validation")
                        && event.outcome() == AuditOutcome.SUCCESS));
    }

    @Test
    void auditsEveryAuthControllerEndpoint() throws Exception {
        List<Endpoint> endpoints = List.of(
                new Endpoint("POST", "/home/auth/home/token/logout", AuditEventCategory.LOGIN, "logout"),
                new Endpoint("POST", "/home/auth/home/token/generate", AuditEventCategory.API_CALL, "token.generate"),
                new Endpoint("POST", "/home/auth/home/token/exchange", AuditEventCategory.LOGIN, "login"),
                new Endpoint("POST", "/home/auth/home/token/refresh", AuditEventCategory.API_CALL, "token.refresh"),
                new Endpoint("POST", "/home/auth/google/validate/id-token", AuditEventCategory.API_CALL, "google.login.validation")
        );

        for (Endpoint endpoint : endpoints) {
            MockHttpServletRequest request = new MockHttpServletRequest(endpoint.method(), endpoint.path());
            MockHttpServletResponse response = new MockHttpServletResponse();
            response.setStatus(HttpServletResponse.SC_OK);

            interceptor.preHandle(request, response, new Object());
            interceptor.afterCompletion(request, response, new Object(), null);
        }

        ArgumentCaptor<AuditEventRequest> events = ArgumentCaptor.forClass(AuditEventRequest.class);
        verify(auditEventClient, times(endpoints.size())).record(events.capture());
        assertEquals(endpoints.size(), events.getAllValues().size());
        for (int i = 0; i < endpoints.size(); i++) {
            Endpoint endpoint = endpoints.get(i);
            AuditEventRequest event = events.getAllValues().get(i);
            assertEquals(endpoint.category(), event.category());
            assertEquals(endpoint.action(), event.action());
            assertEquals(endpoint.method(), event.httpMethod());
            assertEquals(endpoint.path(), event.requestPath());
            assertEquals("anonymous", event.actor());
        }
    }

    @Test
    void doesNotAuditAppToAppTokenValidation() throws Exception {
        for (String method : List.of("GET", "POST")) {
            MockHttpServletRequest request = new MockHttpServletRequest(method, "/home/auth/home/token/validate");
            MockHttpServletResponse response = new MockHttpServletResponse();

            interceptor.preHandle(request, response, new Object());
            interceptor.afterCompletion(request, response, new Object(), null);
        }

        verifyNoInteractions(auditEventClient);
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

    private record Endpoint(String method, String path, AuditEventCategory category, String action) {
    }
}