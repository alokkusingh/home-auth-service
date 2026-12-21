package com.alok.security.audit;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class AuthActivityAuditConfiguration implements WebMvcConfigurer {

    private final AuthActivityAuditInterceptor authActivityAuditInterceptor;

    public AuthActivityAuditConfiguration(AuthActivityAuditInterceptor authActivityAuditInterceptor) {
        this.authActivityAuditInterceptor = authActivityAuditInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(authActivityAuditInterceptor);
    }
}