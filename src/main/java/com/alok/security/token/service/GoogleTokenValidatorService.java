package com.alok.security.token.service;

import com.alok.home.commons.dto.exception.InvalidTokenException;
import com.alok.home.commons.dto.exception.UserNotAuthorizedException;
import com.alok.security.dao.User;
import com.alok.security.model.UserInfoResponse;
import com.alok.security.repository.UserRepository;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.googleapis.javanet.GoogleNetHttpTransport;
import com.google.api.client.json.jackson2.JacksonFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.naming.AuthenticationException;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Collections;
import java.util.function.Consumer;

@Service
public class GoogleTokenValidatorService {


    private final GoogleIdTokenVerifier verifier;
    private final UserRepository userRepository;
    private final EmailService emailService;


    @Autowired
    public GoogleTokenValidatorService(
            @Value("${oauth.google.client.id}") String goggleOauthClientId,
            UserRepository userRepository, EmailService emailService
    ) throws GeneralSecurityException, IOException {
        this(createVerifier(goggleOauthClientId), userRepository, emailService);
    }

    GoogleTokenValidatorService(
            GoogleIdTokenVerifier verifier,
            UserRepository userRepository,
            EmailService emailService
    ) {
        this.userRepository = userRepository;
        this.emailService = emailService;
        this.verifier = verifier;
    }

    private static GoogleIdTokenVerifier createVerifier(String googleOauthClientId)
            throws GeneralSecurityException, IOException {
        System.out.println("goggleOauthClientId: " + googleOauthClientId);
        return new GoogleIdTokenVerifier.Builder(GoogleNetHttpTransport.newTrustedTransport(), JacksonFactory.getDefaultInstance())
                // Specify the CLIENT_ID of the app that accesses the backend:
                .setAudience(Collections.singletonList(googleOauthClientId))
                // Or, if multiple clients access the backend:
                //.setAudience(Arrays.asList(CLIENT_ID_1, CLIENT_ID_2, CLIENT_ID_3)
                .build();
    }


    public UserInfoResponse validateIdTokenAndGetUserInfo(String idTokenString) throws GeneralSecurityException, IOException {
        return validateIdTokenAndGetUserInfo(idTokenString, actor -> { });
    }

    public UserInfoResponse validateIdTokenAndGetUserInfo(
            String idTokenString,
            Consumer<String> validatedActor
    ) throws GeneralSecurityException, IOException {
        GoogleIdToken idToken = verifier.verify(idTokenString);
        if (idToken != null) {
            GoogleIdToken.Payload payload = idToken.getPayload();

            // Print user identifier
            String userId = payload.getSubject();
            System.out.println("User ID: " + userId);

            // Get profile information from payload
            String email = payload.getEmail();
            if (email != null && !email.isBlank()) {
                validatedActor.accept(email);
            }
            boolean emailVerified = payload.getEmailVerified();
            String name = (String) payload.get("name");
            String pictureUrl = (String) payload.get("picture");
            String locale = (String) payload.get("locale");
            String familyName = (String) payload.get("family_name");
            String givenName = (String) payload.get("given_name");

            User user = userRepository.getUserByEmail(email);

            if (user == null) {
                emailService.sendEmail("Unauthorized Access Alert", "User " + email + " tried to access Home Stack");
                throw new UserNotAuthorizedException(email + " is not authorized");
            }

            String userRole = user.getRoles().stream()
                    .map(role -> role.getName())
                    .filter(roleName -> "ADMIN".equalsIgnoreCase(roleName)
                            || "ROLE_ADMIN".equalsIgnoreCase(roleName))
                    .findFirst()
                    .orElseGet(() -> user.getRoles().stream()
                            .map(role -> role.getName())
                            .findFirst()
                            .orElseThrow());

            return new UserInfoResponse(
                    userId,
                    name,
                    email,
                    userRole
            );
        } else {
            System.out.println("Invalid ID token.");
            throw new InvalidTokenException("Token is either tampered/expired/wrong audience");
        }
    }
}
