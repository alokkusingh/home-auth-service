package com.alok.security;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {
		"application.secret=test-only-placeholder",
		"application.security.jwt.secret=test-only-jwt-secret",
		"email.url=http://localhost/home/email/send",
		"email.token.issuer=home-stack-auth",
		"email.token.url=http://localhost/home/auth/home/token/generate",
		"email.token.scope=home_api_rw",
		"email.token.audience=home-stack-email"
})
class HomeAuthoriserApplicationTests {

	@Test
	void contextLoads() {
	}

}
