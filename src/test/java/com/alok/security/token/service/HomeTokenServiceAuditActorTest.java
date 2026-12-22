package com.alok.security.token.service;

import com.alok.home.commons.dto.exception.UserNotAuthorizedException;
import com.alok.security.repository.UserRepository;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HomeTokenServiceAuditActorTest {

    private final JwtUtilsService jwtUtilsService = mock(JwtUtilsService.class);
    private final GoogleTokenValidatorService googleTokenValidatorService = mock(GoogleTokenValidatorService.class);
    private final UserRepository userRepository = mock(UserRepository.class);
    private final HomeTokenService homeTokenService = new HomeTokenService(
            1800,
            "home-stack-auth",
            jwtUtilsService,
            googleTokenValidatorService,
            userRepository
    );

    @Test
    void providesVerifiedEmailToAuditBeforeRejectingUnauthorizedSubject() {
        String email = "not-authorized@example.com";
        when(jwtUtilsService.validateToken("valid-token", null, null)).thenReturn(email);
        AtomicReference<String> auditActor = new AtomicReference<>();

        assertThrows(UserNotAuthorizedException.class,
                () -> homeTokenService.validateToken("valid-token", null, null, auditActor::set));

        assertEquals(email, auditActor.get());
    }

    @Test
    void passesVerifiedGoogleEmailThroughTokenExchangeForAudit() throws Exception {
        String email = "not-authorized@example.com";
        doAnswer(invocation -> {
            Consumer<String> validatedActor = invocation.getArgument(1);
            validatedActor.accept(email);
            throw new UserNotAuthorizedException(email + " is not authorized");
        }).when(googleTokenValidatorService).validateIdTokenAndGetUserInfo(eq("valid-google-token"), any());
        AtomicReference<String> auditActor = new AtomicReference<>();

        assertThrows(UserNotAuthorizedException.class,
                () -> homeTokenService.exchangeAccessTokenUsingIdToken(
                        "valid-google-token", com.alok.security.model.oauth2.TokenProvider.GOOGLE,
                        "home-stack", auditActor::set));

        assertEquals(email, auditActor.get());
    }

    @Test
    void doesNotSetAuditActorWhenTokenValidationFails() {
        when(jwtUtilsService.validateToken("invalid-token", null, null))
                .thenThrow(new IllegalArgumentException("invalid token"));
        AtomicReference<String> auditActor = new AtomicReference<>();

        assertThrows(IllegalArgumentException.class,
                () -> homeTokenService.validateToken("invalid-token", null, null, auditActor::set));

        assertNull(auditActor.get());
    }

    @Test
    void providesValidatedRefreshTokenSubjectToAudit() {
        String email = "user@example.com";
        when(jwtUtilsService.getUsernameFromToken("valid-refresh-token")).thenReturn(email);
        when(jwtUtilsService.generateToken("valid-refresh-token")).thenReturn("access-token");
        when(jwtUtilsService.generateRefreshToken("access-token")).thenReturn("next-refresh-token");
        AtomicReference<String> auditActor = new AtomicReference<>();

        homeTokenService.exchangeAccessTokenUsingRefreshToken("valid-refresh-token", auditActor::set);

        assertEquals(email, auditActor.get());
    }

    @Test
    void doesNotSetRefreshActorWhenRefreshTokenValidationFails() {
        doThrow(new IllegalArgumentException("invalid refresh token"))
                .when(jwtUtilsService).validateRefreshToken("invalid-refresh-token");
        AtomicReference<String> auditActor = new AtomicReference<>();

        assertThrows(IllegalArgumentException.class,
                () -> homeTokenService.exchangeAccessTokenUsingRefreshToken("invalid-refresh-token", auditActor::set));

        assertNull(auditActor.get());
    }
}