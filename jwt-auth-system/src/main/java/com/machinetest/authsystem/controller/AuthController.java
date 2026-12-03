package com.machinetest.authsystem.controller;

import com.machinetest.authsystem.dto.AuthDtos.*;
import com.machinetest.authsystem.dto.SignupRequest;
import com.machinetest.authsystem.security.JwtAuthenticationFilter;
import com.machinetest.authsystem.service.AuthService;
import io.jsonwebtoken.Claims;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;

@RestController
@RequestMapping("/api/auth")
@Tag(name = "1. Authentication", description = "Sign-up, OTP verification, login and logout")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/signup")
    @SecurityRequirements // public
    @Operation(summary = "Register a new user",
            description = "Validates the input, blocks restricted countries (detected from the caller's IP), "
                    + "stores a BCrypt-hashed password and sends a 6-digit OTP.")
    @Parameter(name = "X-Country-Code", in = ParameterIn.HEADER, required = false,
            description = "Testing only (when app.geo.allow-header-override=true): pretend to be in this country, e.g. IR")
    @ApiResponse(responseCode = "201", description = "User created, OTP sent")
    @ApiResponse(responseCode = "400", description = "Validation failed")
    @ApiResponse(responseCode = "403", description = "Sign-up not allowed from this country")
    @ApiResponse(responseCode = "409", description = "Username or email already exists")
    public ResponseEntity<SignupResponse> signup(@Valid @RequestBody SignupRequest request,
                                                 HttpServletRequest httpRequest) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.signup(request, httpRequest));
    }

    @PostMapping("/verify-otp")
    @SecurityRequirements
    @Operation(summary = "Verify the sign-up OTP to activate the account")
    public MessageResponse verifyOtp(@Valid @RequestBody VerifyOtpRequest request) {
        return new MessageResponse(authService.verifyOtp(request.username(), request.otp()));
    }

    @PostMapping("/resend-otp")
    @SecurityRequirements
    @Operation(summary = "Send a new OTP to an unverified user")
    public SignupResponse resendOtp(@Valid @RequestBody ResendOtpRequest request) {
        return authService.resendOtp(request.username());
    }

    @PostMapping("/login")
    @SecurityRequirements
    @Operation(summary = "Log in and receive a JWT",
            description = "On success returns the access token; call /api/dashboard with it. "
                    + "On failure responds 303 See Other -> /api/error, which returns \"Login Failed\".")
    @ApiResponse(responseCode = "200", description = "Login successful, token returned")
    @ApiResponse(responseCode = "303", description = "Invalid login - redirected to the Error endpoint")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        return authService.login(request.username(), request.password())
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.SEE_OTHER)
                        .location(URI.create("/api/error"))
                        .body(new MessageResponse("Login Failed")));
    }

    @PostMapping("/logout")
    @Operation(summary = "Log out (revokes the current token)",
            description = "After logout the same token is rejected by every endpoint, including Dashboard.")
    public MessageResponse logout(HttpServletRequest request) {
        Claims claims = (Claims) request.getAttribute(JwtAuthenticationFilter.CLAIMS_ATTRIBUTE);
        return new MessageResponse(authService.logout(claims));
    }
}
