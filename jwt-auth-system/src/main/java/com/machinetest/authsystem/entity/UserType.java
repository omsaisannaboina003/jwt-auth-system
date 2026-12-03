package com.machinetest.authsystem.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * The two user types allowed by the specification.
 * JSON uses the display names exactly as written in the spec: "Standard User" and "Administrator".
 */
public enum UserType {

    STANDARD_USER("Standard User"),
    ADMINISTRATOR("Administrator");

    private final String displayName;

    UserType(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    /** Spring Security authority name, e.g. ROLE_ADMINISTRATOR. */
    public String authority() {
        return "ROLE_" + name();
    }

    /**
     * Accepts "Standard User" / "Administrator" (case-insensitive) as well as the enum names.
     * Anything else is rejected, which surfaces as a 400 validation error.
     */
    @JsonCreator
    public static UserType fromValue(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        for (UserType type : values()) {
            if (type.displayName.equalsIgnoreCase(trimmed) || type.name().equalsIgnoreCase(trimmed)) {
                return type;
            }
        }
        throw new IllegalArgumentException(
                "User Type must be either 'Standard User' or 'Administrator'");
    }
}
