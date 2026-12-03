package com.machinetest.authsystem.controller;

import com.machinetest.authsystem.dto.AuthDtos.MessageResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/**
 * Dashboard (any logged-in user), Settings (Administrator only) and the Error endpoint
 * that failed logins are sent to.
 */
@RestController
@RequestMapping("/api")
@Tag(name = "2. Dashboard, Settings & Error")
public class PageController {

    @GetMapping("/dashboard")
    @Operation(summary = "Dashboard - returns \"Welcome <Username>\" for any logged-in user")
    public MessageResponse dashboard(Authentication auth) {
        return new MessageResponse("Welcome " + auth.getName());
    }

    /** Role check is enforced in SecurityConfig: hasRole("ADMINISTRATOR"). */
    @GetMapping("/settings")
    @Operation(summary = "Settings - Administrator only (Standard User gets 403)")
    public MessageResponse settings(Authentication auth) {
        return new MessageResponse("Settings access granted to Administrator " + auth.getName());
    }

    @RequestMapping(value = "/error", method = {RequestMethod.GET, RequestMethod.POST})
    @SecurityRequirements
    @Operation(summary = "Error endpoint - failed logins are redirected here and get \"Login Failed\"")
    public ResponseEntity<MessageResponse> loginError() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(new MessageResponse("Login Failed"));
    }
}
