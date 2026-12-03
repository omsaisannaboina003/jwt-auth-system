package com.machinetest.authsystem.service;

import com.machinetest.authsystem.dto.AuthDtos.LoginResponse;
import com.machinetest.authsystem.dto.AuthDtos.SignupResponse;
import com.machinetest.authsystem.dto.SignupRequest;
import com.machinetest.authsystem.entity.User;
import com.machinetest.authsystem.exception.ApiException;
import com.machinetest.authsystem.repository.UserRepository;
import com.machinetest.authsystem.security.JwtService;
import com.machinetest.authsystem.security.TokenBlacklistService;
import io.jsonwebtoken.Claims;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;
import java.util.Optional;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final TokenBlacklistService blacklist;
    private final CountryService countryService;
    private final OtpService otpService;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager, JwtService jwtService,
                       TokenBlacklistService blacklist, CountryService countryService, OtpService otpService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.blacklist = blacklist;
        this.countryService = countryService;
        this.otpService = otpService;
    }

    /**
     * Sign-up: country check -> uniqueness check -> hash password -> save as unverified -> issue OTP.
     */
    @Transactional
    public SignupResponse signup(SignupRequest req, HttpServletRequest httpRequest) {
        CountryService.CountryInfo country = countryService.validateSignupAllowed(httpRequest);

        if (userRepository.existsByUsernameIgnoreCase(req.username())) {
            throw ApiException.conflict("Username is already taken");
        }
        if (userRepository.existsByEmailIgnoreCase(req.email())) {
            throw ApiException.conflict("Email is already registered");
        }

        User user = new User();
        user.setUsername(req.username());
        user.setEmail(req.email().toLowerCase(Locale.ROOT));
        user.setPasswordHash(passwordEncoder.encode(req.password()));
        user.setUserType(req.userType());
        user.setCountryCode(country.code());
        String otp = otpService.issue(user);
        userRepository.save(user);

        return new SignupResponse(
                "Sign-up successful. Verify the OTP sent to your email to activate your account.",
                user.getUsername(), user.getUserType().getDisplayName(), country.name(),
                otpService.exposeInResponse() ? otp : null);
    }

    @Transactional(noRollbackFor = ApiException.class) // keep the failed-attempt counter
    public String verifyOtp(String username, String otp) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> ApiException.badRequest("Invalid username or OTP"));
        if (user.isVerified()) {
            return "Account is already verified. You can log in.";
        }
        OtpService.Result result = otpService.verify(user, otp);
        userRepository.save(user);
        return switch (result) {
            case VALID -> {
                user.setVerified(true);
                userRepository.save(user);
                yield "OTP verified successfully. You can now log in.";
            }
            case INVALID -> throw ApiException.badRequest("Invalid username or OTP");
            case EXPIRED -> throw ApiException.badRequest("OTP has expired. Please request a new one.");
            case TOO_MANY_ATTEMPTS -> throw ApiException.tooManyRequests(
                    "Too many wrong attempts. Please request a new OTP.");
            case NONE_ISSUED -> throw ApiException.badRequest("No OTP pending. Please request a new one.");
        };
    }

    @Transactional
    public SignupResponse resendOtp(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> ApiException.notFound("User not found"));
        if (user.isVerified()) {
            throw ApiException.badRequest("Account is already verified");
        }
        String otp = otpService.issue(user);
        userRepository.save(user);
        return new SignupResponse("A new OTP has been sent to your email.", user.getUsername(),
                user.getUserType().getDisplayName(), user.getCountryCode(),
                otpService.exposeInResponse() ? otp : null);
    }

    /**
     * @return a token response, or empty when the credentials are wrong / the account is not verified.
     */
    public Optional<LoginResponse> login(String username, String password) {
        try {
            Authentication auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(username, password));
            String role = auth.getAuthorities().iterator().next().getAuthority();
            String token = jwtService.generateToken(auth.getName(), role);
            return Optional.of(new LoginResponse("Login successful", token, "Bearer",
                    jwtService.getExpirationSeconds(), "/api/dashboard"));
        } catch (AuthenticationException ex) {
            return Optional.empty();
        }
    }

    /** Revokes the current token so it can no longer be used on any endpoint. */
    public String logout(Claims claims) {
        blacklist.revoke(claims.getId(), claims.getExpiration().toInstant());
        return claims.getSubject() + " Logged Out";
    }
}
