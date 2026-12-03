package com.machinetest.authsystem.security;

import com.machinetest.authsystem.config.AppProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;

/**
 * Creates and validates JWTs (HS256).
 * <p>
 * Every token carries: sub (username), role, jti (unique id used for logout),
 * iss (issuer), iat (issued at) and exp (expiration time).
 */
@Service
public class JwtService {

    public static final String ROLE_CLAIM = "role";

    private final SecretKey signingKey;
    private final long expirationMinutes;
    private final String issuer;

    public JwtService(AppProperties props) {
        byte[] keyBytes = Decoders.BASE64.decode(props.jwt().secret());
        if (keyBytes.length < 32) {
            throw new IllegalStateException("app.jwt.secret must be at least 256 bits (32 bytes) once Base64-decoded");
        }
        this.signingKey = io.jsonwebtoken.security.Keys.hmacShaKeyFor(keyBytes);
        this.expirationMinutes = props.jwt().expirationMinutes();
        this.issuer = props.jwt().issuer();
    }

    public String generateToken(String username, String role) {
        Instant now = Instant.now();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(username)
                .issuer(issuer)
                .claim(ROLE_CLAIM, role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(expirationMinutes, ChronoUnit.MINUTES)))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Verifies signature, expiration and issuer.
     *
     * @return the claims, or empty if the token is invalid in any way.
     */
    public Optional<Claims> parseAndValidate(String token) {
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(signingKey)
                    .requireIssuer(issuer)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            return Optional.of(claims);
        } catch (JwtException | IllegalArgumentException ex) {
            return Optional.empty();
        }
    }

    public long getExpirationSeconds() {
        return expirationMinutes * 60;
    }
}
