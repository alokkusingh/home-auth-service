# Agent Guide

## Scope
- This Spring Boot service validates Google OpenID identity tokens and applies Home Stack authorization rules.
- The Maven compiler targets Java 25; use the wrapper in this repository.

## Development
- Build with `./mvnw clean package`; run focused tests with `./mvnw test`.
- Preserve token-signature, issuer/audience, expiry, and authorization checks. Do not weaken authentication to make a test or local flow pass.
- Keep OAuth client IDs and other deployment configuration external to the repository; never commit credentials or tokens.
- Check the existing security configuration and shared `home-commons` usage before changing request or response contracts.