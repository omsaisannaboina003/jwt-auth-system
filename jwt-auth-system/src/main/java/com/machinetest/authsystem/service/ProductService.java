package com.machinetest.authsystem.service;

import com.machinetest.authsystem.dto.ProductDtos.PageResponse;
import com.machinetest.authsystem.dto.ProductDtos.ProductRequest;
import com.machinetest.authsystem.dto.ProductDtos.ProductResponse;
import com.machinetest.authsystem.entity.Product;
import com.machinetest.authsystem.exception.ApiException;
import com.machinetest.authsystem.repository.ProductRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.util.Locale;
import java.util.Set;

@Service
public class ProductService {

    /** Whitelist of sortable fields - prevents sorting on arbitrary/internal columns. */
    private static final Set<String> SORTABLE = Set.of("id", "name", "price", "category", "quantity",
            "createdAt", "updatedAt");
    private static final int MAX_PAGE_SIZE = 100;

    private final ProductRepository repository;

    public ProductService(ProductRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public ProductResponse create(ProductRequest req, String username) {
        Product p = new Product();
        apply(p, req);
        p.setCreatedBy(username);
        return ProductResponse.from(repository.save(p));
    }

    @Transactional(readOnly = true)
    public ProductResponse get(Long id) {
        return ProductResponse.from(find(id));
    }

    @Transactional
    public ProductResponse update(Long id, ProductRequest req) {
        Product p = find(id);
        apply(p, req);
        return ProductResponse.from(repository.save(p));
    }

    @Transactional
    public void delete(Long id) {
        repository.delete(find(id));
    }

    /**
     * Paginated, sorted and filtered listing. All filters are optional.
     * Queries are built with the JPA Criteria API (parameterised) so user input
     * can never be injected into SQL.
     */
    @Transactional(readOnly = true)
    public PageResponse<ProductResponse> search(String name, String category, BigDecimal minPrice,
                                                BigDecimal maxPrice, int page, int size,
                                                String sortBy, String direction) {
        if (page < 0) {
            throw ApiException.badRequest("page must be 0 or greater");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw ApiException.badRequest("size must be between 1 and " + MAX_PAGE_SIZE);
        }
        if (!SORTABLE.contains(sortBy)) {
            throw ApiException.badRequest("sortBy must be one of " + SORTABLE);
        }
        if (minPrice != null && maxPrice != null && minPrice.compareTo(maxPrice) > 0) {
            throw ApiException.badRequest("minPrice cannot be greater than maxPrice");
        }
        Sort.Direction dir = "desc".equalsIgnoreCase(direction) ? Sort.Direction.DESC : Sort.Direction.ASC;

        Specification<Product> spec = Specification.where(null);
        if (name != null && !name.isBlank()) {
            String pattern = "%" + escapeLike(name.trim().toLowerCase(Locale.ROOT)) + "%";
            spec = spec.and((root, q, cb) -> cb.like(cb.lower(root.get("name")), pattern, '\\'));
        }
        if (category != null && !category.isBlank()) {
            String cat = category.trim().toLowerCase(Locale.ROOT);
            spec = spec.and((root, q, cb) -> cb.equal(cb.lower(root.get("category")), cat));
        }
        if (minPrice != null) {
            spec = spec.and((root, q, cb) -> cb.greaterThanOrEqualTo(root.get("price"), minPrice));
        }
        if (maxPrice != null) {
            spec = spec.and((root, q, cb) -> cb.lessThanOrEqualTo(root.get("price"), maxPrice));
        }

        Page<Product> result = repository.findAll(spec, PageRequest.of(page, size, Sort.by(dir, sortBy)));
        return new PageResponse<>(result.map(ProductResponse::from).getContent(), result.getNumber(),
                result.getSize(), result.getTotalElements(), result.getTotalPages(), result.isLast(),
                sortBy + "," + dir.name().toLowerCase(Locale.ROOT));
    }

    private Product find(Long id) {
        return repository.findById(id)
                .orElseThrow(() -> ApiException.notFound("Product with id " + id + " not found"));
    }

    private static void apply(Product p, ProductRequest req) {
        p.setName(req.name().trim());
        p.setDescription(req.description() == null ? null : req.description().trim());
        p.setPrice(req.price());
        p.setCategory(req.category().trim());
        p.setQuantity(req.quantity());
    }

    /** Escape LIKE wildcards so a search for "50%" matches the literal text. */
    private static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
