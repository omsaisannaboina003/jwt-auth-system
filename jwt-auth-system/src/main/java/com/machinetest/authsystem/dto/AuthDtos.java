package com.machinetest.authsystem.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

/**
 * Small request/response records used by the authentication endpoints.
 */
public final class AuthDtos {

    private AuthDtos() {
    }

    public record LoginRequest(
            @Schema(example = "sai_sannaboina") @NotBlank(message = "Username is required") String username,
            @Schema(example = "Secure@123") @NotBlank(message = "Password is required") String password) {
    }

    public record VerifyOtpRequest(
            @Schema(example = "sai_sannaboina") @NotBlank(message = "Username is required") String username,
            @Schema(example = "482913")
            @NotBlank(message = "OTP is required")
            @Pattern(regexp = "^\\d{6}$", message = "OTP must be 6 digits")
            String otp) {
    }

    public record ResendOtpRequest(
            @Schema(example = "sai_sannaboina") @NotBlank(message = "Username is required") String username) {
    }

    /**
     * Returned after sign-up / resend. {@code devOtp} is only filled when
     * {@code app.otp.expose-in-response=true} (local testing without an email/SMS provider).
     */
    public record SignupResponse(String message, String username, String userType, String country,
                                 String devOtp) {
    }

    public record LoginResponse(String message, String accessToken, String tokenType,
                                long expiresInSeconds, String dashboardUrl) {
    }

    public record MessageResponse(String message) {
    }
}
