package com.machinetest.authsystem.controller;

import com.machinetest.authsystem.dto.ProductDtos.PageResponse;
import com.machinetest.authsystem.dto.ProductDtos.ProductRequest;
import com.machinetest.authsystem.dto.ProductDtos.ProductResponse;
import com.machinetest.authsystem.service.ProductService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.math.BigDecimal;

/** Product CRUD. Every endpoint requires a valid JWT (see SecurityConfig). */
@RestController
@RequestMapping("/api/products")
@Tag(name = "3. Products", description = "CRUD with pagination, sorting and filtering - login required")
public class ProductController {

    private final ProductService productService;

    public ProductController(ProductService productService) {
        this.productService = productService;
    }

    @PostMapping
    @Operation(summary = "Create a product")
    public ResponseEntity<ProductResponse> create(@Valid @RequestBody ProductRequest request, Authentication auth) {
        ProductResponse created = productService.create(request, auth.getName());
        var location = ServletUriComponentsBuilder.fromCurrentRequest().path("/{id}")
                .buildAndExpand(created.id()).toUri();
        return ResponseEntity.created(location).body(created);
    }

    @GetMapping
    @Operation(summary = "List products",
            description = "Filters: name (contains, case-insensitive), category (exact), minPrice, maxPrice. "
                    + "Paging: page (0-based), size (1-100). Sorting: sortBy (id, name, price, category, "
                    + "quantity, createdAt, updatedAt) and direction (asc/desc).")
    public PageResponse<ProductResponse> list(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) BigDecimal minPrice,
            @RequestParam(required = false) BigDecimal maxPrice,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            @RequestParam(defaultValue = "id") String sortBy,
            @RequestParam(defaultValue = "asc") String direction) {
        return productService.search(name, category, minPrice, maxPrice, page, size, sortBy, direction);
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get a product by id")
    public ProductResponse get(@PathVariable Long id) {
        return productService.get(id);
    }

    @PutMapping("/{id}")
    @Operation(summary = "Update a product")
    public ProductResponse update(@PathVariable Long id, @Valid @RequestBody ProductRequest request) {
        return productService.update(id, request);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Delete a product")
    public void delete(@PathVariable Long id) {
        productService.delete(id);
    }
}
