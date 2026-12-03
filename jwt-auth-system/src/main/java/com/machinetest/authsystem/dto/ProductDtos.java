package com.machinetest.authsystem.dto;

import com.machinetest.authsystem.entity.Product;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

public final class ProductDtos {

    private ProductDtos() {
    }

    public record ProductRequest(
            @Schema(example = "Wireless Mouse")
            @NotBlank(message = "Name is required")
            @Size(max = 100, message = "Name must be at most 100 characters")
            String name,

            @Schema(example = "Ergonomic 2.4GHz wireless mouse")
            @Size(max = 500, message = "Description must be at most 500 characters")
            String description,

            @Schema(example = "799.00")
            @NotNull(message = "Price is required")
            @DecimalMin(value = "0.0", inclusive = false, message = "Price must be greater than 0")
            @Digits(integer = 10, fraction = 2, message = "Price can have at most 2 decimal places")
            BigDecimal price,

            @Schema(example = "Electronics")
            @NotBlank(message = "Category is required")
            @Size(max = 50, message = "Category must be at most 50 characters")
            String category,

            @Schema(example = "25")
            @NotNull(message = "Quantity is required")
            @Min(value = 0, message = "Quantity cannot be negative")
            Integer quantity) {
    }

    public record ProductResponse(Long id, String name, String description, BigDecimal price,
                                  String category, Integer quantity, String createdBy,
                                  Instant createdAt, Instant updatedAt) {

        public static ProductResponse from(Product p) {
            return new ProductResponse(p.getId(), p.getName(), p.getDescription(), p.getPrice(),
                    p.getCategory(), p.getQuantity(), p.getCreatedBy(), p.getCreatedAt(), p.getUpdatedAt());
        }
    }

    /** Stable page envelope (instead of serialising Spring's PageImpl directly). */
    public record PageResponse<T>(List<T> content, int page, int size, long totalElements,
                                  int totalPages, boolean last, String sort) {
    }
}
