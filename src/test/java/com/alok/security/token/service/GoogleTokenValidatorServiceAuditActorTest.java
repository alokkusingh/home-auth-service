package com.alok.security.token.service;

import com.alok.home.commons.dto.exception.InvalidTokenException;
import com.alok.home.commons.dto.exception.UserNotAuthorizedException;
import com.alok.security.repository.UserRepository;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class GoogleTokenValidatorServiceAuditActorTest {

    @Test
    void providesVerifiedEmailToAuditBeforeRejectingUnauthorizedGoogleUser() throws Exception {
        String email = "not-authorized@example.com";
        GoogleIdTokenVerifier verifier = mock(GoogleIdTokenVerifier.class);
        GoogleIdToken idToken = mock(GoogleIdToken.class);
        GoogleIdToken.Payload payload = mock(GoogleIdToken.Payload.class);
        UserRepository userRepository = mock(UserRepository.class);
        EmailService emailService = mock(EmailService.class);
        GoogleTokenValidatorService service = new GoogleTokenValidatorService(verifier, userRepository, emailService);
        AtomicReference<String> auditActor = new AtomicReference<>();

        when(verifier.verify("valid-google-token")).thenReturn(idToken);
        when(idToken.getPayload()).thenReturn(payload);
        when(payload.getSubject()).thenReturn("google-subject");
        when(payload.getEmail()).thenReturn(email);
        when(payload.getEmailVerified()).thenReturn(true);
        assertThrows(UserNotAuthorizedException.class,
                () -> service.validateIdTokenAndGetUserInfo("valid-google-token", auditActor::set));

        assertEquals(email, auditActor.get());
    }

    @Test
    void doesNotProvideActorWhenGoogleTokenCannotBeVerified() throws Exception {
        GoogleIdTokenVerifier verifier = mock(GoogleIdTokenVerifier.class);
        UserRepository userRepository = mock(UserRepository.class);
        EmailService emailService = mock(EmailService.class);
        GoogleTokenValidatorService service = new GoogleTokenValidatorService(verifier, userRepository, emailService);
        AtomicReference<String> auditActor = new AtomicReference<>();

        when(verifier.verify("invalid-google-token")).thenReturn(null);

        assertThrows(InvalidTokenException.class,
                () -> service.validateIdTokenAndGetUserInfo("invalid-google-token", auditActor::set));

        assertNull(auditActor.get());
    }
}