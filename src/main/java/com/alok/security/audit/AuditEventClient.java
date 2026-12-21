package com.alok.security.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.web.client.RestTemplate;

import java.time.Duration;

@Component
public class AuditEventClient {

    private static final Logger log = LoggerFactory.getLogger(AuditEventClient.class);

    private final RestTemplate restTemplate;
    private final String serviceUrl;
    private final String apiKey;

    public AuditEventClient(
            RestTemplateBuilder builder,
            @Value("${audit.service-url:}") String serviceUrl,
            @Value("${audit.ingest.api-key:}") String apiKey
    ) {
        this.restTemplate = builder
                .setConnectTimeout(Duration.ofMillis(300))
                .setReadTimeout(Duration.ofMillis(700))
                .build();
        this.serviceUrl = serviceUrl;
        this.apiKey = apiKey;
    }

    public void record(AuditEventRequest event) {
        if (serviceUrl.isBlank() || apiKey.isBlank()) {
            return;
        }

        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Audit-Key", apiKey);
        try {
            restTemplate.postForEntity(serviceUrl, new HttpEntity<>(event, headers), Void.class);
        } catch (RuntimeException exception) {
            log.warn("Unable to deliver event to the audit service");
        }
    }
}