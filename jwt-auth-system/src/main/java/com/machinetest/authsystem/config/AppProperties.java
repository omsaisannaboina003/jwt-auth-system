package com.machinetest.authsystem.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * All application-specific settings, bound from the {@code app.*} keys in application.yml.
 */
@ConfigurationProperties(prefix = "app")
public record AppProperties(Jwt jwt, Otp otp, Geo geo) {

    /**
     * @param secret            Base64-encoded HMAC key, at least 256 bits (32 bytes).
     * @param expirationMinutes token lifetime ("Expiration Time" claim).
     * @param issuer            value of the "iss" claim, checked on every request.
     */
    public record Jwt(String secret, long expirationMinutes, String issuer) {
    }

    /**
     * @param expiryMinutes    how long an OTP stays valid.
     * @param maxAttempts      wrong guesses allowed before a new OTP must be requested.
     * @param exposeInResponse return the OTP in the API response (local testing only - no email provider).
     */
    public record Otp(int expiryMinutes, int maxAttempts, boolean exposeInResponse) {
    }

    /**
     * @param blockedCountries    ISO-3166 alpha-2 codes that may not sign up.
     * @param lookupUrl           IP geolocation endpoint; {ip} is replaced with the client IP.
     * @param allowHeaderOverride accept an X-Country-Code header (testing only).
     * @param failOpen            allow sign-up when the location cannot be determined.
     */
    public record Geo(List<String> blockedCountries, String lookupUrl, boolean allowHeaderOverride,
                      boolean failOpen) {
    }
}
