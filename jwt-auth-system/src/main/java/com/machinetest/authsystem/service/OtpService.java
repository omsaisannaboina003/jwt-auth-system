package com.machinetest.authsystem.service;

import com.machinetest.authsystem.config.AppProperties;
import com.machinetest.authsystem.entity.User;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Generates and checks 6-digit sign-up OTPs.
 * Only a BCrypt hash of the OTP is stored, with an expiry time and an attempt counter.
 * <p>
 * Delivery: no email/SMS provider is configured, so the OTP is written to the
 * application log (and optionally returned in the response for local testing).
 * Plug a mail sender into {@link #deliver} to send real emails.
 */
@Service
public class OtpService {

    private static final Logger log = LoggerFactory.getLogger(OtpService.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final PasswordEncoder passwordEncoder;
    private final AppProperties.Otp config;

    public OtpService(PasswordEncoder passwordEncoder, AppProperties props) {
        this.passwordEncoder = passwordEncoder;
        this.config = props.otp();
    }

    /** Creates a fresh OTP on the user (not yet saved) and returns the plain value for delivery. */
    public String issue(User user) {
        String otp = String.format("%06d", RANDOM.nextInt(1_000_000));
        user.setOtpHash(passwordEncoder.encode(otp));
        user.setOtpExpiresAt(Instant.now().plus(config.expiryMinutes(), ChronoUnit.MINUTES));
        user.setOtpAttempts(0);
        deliver(user, otp);
        return otp;
    }

    public enum Result { VALID, INVALID, EXPIRED, TOO_MANY_ATTEMPTS, NONE_ISSUED }

    /** Checks the OTP and updates the attempt counter / clears it on success (caller saves). */
    public Result verify(User user, String otp) {
        if (user.getOtpHash() == null || user.getOtpExpiresAt() == null) {
            return Result.NONE_ISSUED;
        }
        if (user.getOtpAttempts() >= config.maxAttempts()) {
            return Result.TOO_MANY_ATTEMPTS;
        }
        if (Instant.now().isAfter(user.getOtpExpiresAt())) {
            return Result.EXPIRED;
        }
        if (!passwordEncoder.matches(otp, user.getOtpHash())) {
            user.setOtpAttempts(user.getOtpAttempts() + 1);
            return Result.INVALID;
        }
        user.setOtpHash(null);
        user.setOtpExpiresAt(null);
        user.setOtpAttempts(0);
        return Result.VALID;
    }

    public boolean exposeInResponse() {
        return config.exposeInResponse();
    }

    private void deliver(User user, String otp) {
        log.info("OTP for user '{}' ({}): {} - valid for {} minutes",
                user.getUsername(), user.getEmail(), otp, config.expiryMinutes());
    }
}
