package com.machinetest.authsystem.dto;

import com.machinetest.authsystem.entity.UserType;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Sign-up payload. Every rule from the machine-test spec is enforced here.
 */
public record SignupRequest(

        @Schema(example = "sai_sannaboina")
        @NotBlank(message = "Username is required")
        @Size(min = 8, max = 50, message = "Username should be 8 to 50 characters")
        // Restricting the character set also blocks injection payloads in the username.
        @Pattern(regexp = "^[A-Za-z0-9._-]+$",
                message = "Username may contain only letters, digits, '.', '_' and '-'")
        String username,

        @Schema(example = "sai_sannaboina@example.com")
        @NotBlank(message = "Email is required")
        @Email(message = "Email format is invalid")
        @Size(max = 254, message = "Email is too long")
        @Pattern(regexp = "^(?=.*@)(?=.*_).+$", message = "Email must contain @ and _")
        String email,

        @Schema(example = "Secure@123")
        @NotBlank(message = "Password is required")
        @Pattern(regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^A-Za-z0-9]).{8,12}$",
                message = "Password length should be 8 to 12 and contain at least 1 capital letter, "
                        + "1 small letter, 1 special character and 1 number")
        String password,

        @Schema(example = "Standard User", allowableValues = {"Standard User", "Administrator"})
        @NotNull(message = "User Type is required ('Standard User' or 'Administrator')")
        UserType userType
) {
}
