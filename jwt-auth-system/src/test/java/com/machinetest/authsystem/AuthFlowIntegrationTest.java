package com.machinetest.authsystem;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.machinetest.authsystem.repository.ProductRepository;
import com.machinetest.authsystem.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-end tests for every requirement in the machine-test document.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthFlowIntegrationTest {

    private static final String PASSWORD = "Secure@123";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired UserRepository userRepository;
    @Autowired ProductRepository productRepository;

    @BeforeEach
    void clean() {
        productRepository.deleteAll();
        userRepository.deleteAll();
    }

    // ---------- 1. Sign-up validation ----------

    @Test
    void signupRejectsEveryInvalidField() throws Exception {
        mvc.perform(post("/api/auth/signup").header("X-Country-Code", "IN")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of(
                                "username", "short",                 // < 8 chars
                                "email", "plainuser@example.com",    // no underscore
                                "password", "weakpassword",          // no capital, digit, special
                                "userType", "Standard User"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.username", containsString("8 to 50")))
                .andExpect(jsonPath("$.fieldErrors.email", containsString("@ and _")))
                .andExpect(jsonPath("$.fieldErrors.password", containsString("8 to 12")));
    }

    @Test
    void signupRejectsPasswordLongerThan12() throws Exception {
        signupRaw("valid_user1", "valid_user1@example.com", "Secure@123456", "Standard User", "IN")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    @Test
    void signupRejectsUnknownUserType() throws Exception {
        signupRaw("valid_user1", "valid_user1@example.com", PASSWORD, "Guest", "IN")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("Standard User")));
    }

    @Test
    void signupBlockedFromRestrictedCountry() throws Exception {
        signupRaw("blocked_user", "blocked_user@example.com", PASSWORD, "Standard User", "IR")
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message", containsString("not allowed")));
        assertThat(userRepository.count()).isZero();
    }

    @Test
    void duplicateUsernameIsRejected() throws Exception {
        registerAndVerify("dup_user01", "Standard User");
        signupRaw("dup_user01", "other_mail@example.com", PASSWORD, "Standard User", "IN")
                .andExpect(status().isConflict());
    }

    @Test
    void passwordIsStoredAsBcryptHashNotPlainText() throws Exception {
        registerAndVerify("hash_check1", "Standard User");
        String stored = userRepository.findByUsername("hash_check1").orElseThrow().getPasswordHash();
        assertThat(stored).isNotEqualTo(PASSWORD).startsWith("$2a$");
    }

    // ---------- OTP ----------

    @Test
    void unverifiedUserCannotLogIn_andWrongOtpIsRejected() throws Exception {
        signupRaw("otp_user01", "otp_user01@example.com", PASSWORD, "Standard User", "IN")
                .andExpect(status().isCreated());

        login("otp_user01", PASSWORD).andExpect(status().isSeeOther());

        mvc.perform(post("/api/auth/verify-otp").contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("username", "otp_user01", "otp", "000000"))))
                .andExpect(status().isBadRequest());
    }

    // ---------- 2. JWT login ----------

    @Test
    void successfulLoginReturnsJwtAndDashboardWelcomesUser() throws Exception {
        registerAndVerify("standard_u1", "Standard User");
        String token = loginToken("standard_u1");

        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Welcome standard_u1"));
    }

    @Test
    void invalidLoginRedirectsToErrorEndpointWithLoginFailed() throws Exception {
        registerAndVerify("standard_u2", "Standard User");

        login("standard_u2", "Wrong@123")
                .andExpect(status().isSeeOther())
                .andExpect(header().string("Location", "/api/error"));

        mvc.perform(get("/api/error"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Login Failed"));
    }

    @Test
    void dashboardWithoutOrWithBadTokenIsUnauthorized() throws Exception {
        mvc.perform(get("/api/dashboard")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer not.a.jwt"))
                .andExpect(status().isUnauthorized());
    }

    // ---------- 3. Role management ----------

    @Test
    void onlyAdministratorCanAccessSettings() throws Exception {
        registerAndVerify("standard_u3", "Standard User");
        registerAndVerify("admin_user1", "Administrator");

        mvc.perform(get("/api/settings").header("Authorization", "Bearer " + loginToken("standard_u3")))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/settings").header("Authorization", "Bearer " + loginToken("admin_user1")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message", containsString("admin_user1")));
    }

    // ---------- 4. Logout ----------

    @Test
    void logoutRevokesTokenEverywhere() throws Exception {
        registerAndVerify("logout_user", "Administrator");
        String token = loginToken("logout_user");

        mvc.perform(post("/api/auth/logout").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("logout_user Logged Out"));

        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/settings").header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/products").header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    // ---------- Products ----------

    @Test
    void productsRequireAuthentication() throws Exception {
        mvc.perform(get("/api/products")).andExpect(status().isUnauthorized());
    }

    @Test
    void productCrudWithPaginationSortingAndFiltering() throws Exception {
        registerAndVerify("product_usr", "Standard User");
        String auth = "Bearer " + loginToken("product_usr");

        // Create
        MvcResult created = mvc.perform(post("/api/products").header("Authorization", auth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("name", "Wireless Mouse", "price", 799.00,
                                "category", "Electronics", "quantity", 25))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.createdBy").value("product_usr"))
                .andReturn();
        long id = json.readTree(created.getResponse().getContentAsString()).get("id").asLong();

        createProduct(auth, "Keyboard", 1499.00, "Electronics");
        createProduct(auth, "Notebook", 99.00, "Stationery");

        // Invalid product
        mvc.perform(post("/api/products").header("Authorization", auth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("name", "", "price", -5, "category", "X", "quantity", 1))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.name").exists())
                .andExpect(jsonPath("$.fieldErrors.price").exists());

        // Read one
        mvc.perform(get("/api/products/" + id).header("Authorization", auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Wireless Mouse"));

        // Filter + sort + paginate
        mvc.perform(get("/api/products").header("Authorization", auth)
                        .param("category", "electronics").param("sortBy", "price")
                        .param("direction", "desc").param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.totalPages").value(2))
                .andExpect(jsonPath("$.content", hasSize(1)))
                .andExpect(jsonPath("$.content[0].name").value("Keyboard"));

        mvc.perform(get("/api/products").header("Authorization", auth).param("maxPrice", "100"))
                .andExpect(jsonPath("$.content[0].name").value("Notebook"));

        mvc.perform(get("/api/products").header("Authorization", auth).param("sortBy", "password"))
                .andExpect(status().isBadRequest());

        // Update
        mvc.perform(put("/api/products/" + id).header("Authorization", auth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("name", "Wireless Mouse Pro", "price", 999.00,
                                "category", "Electronics", "quantity", 10))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Wireless Mouse Pro"));

        // Delete
        mvc.perform(delete("/api/products/" + id).header("Authorization", auth))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/products/" + id).header("Authorization", auth))
                .andExpect(status().isNotFound());
    }

    // ---------- helpers ----------

    private void registerAndVerify(String username, String userType) throws Exception {
        MvcResult res = signupRaw(username, username + "@example.com", PASSWORD, userType, "IN")
                .andExpect(status().isCreated())
                .andReturn();
        String otp = json.readTree(res.getResponse().getContentAsString()).get("devOtp").asText();
        mvc.perform(post("/api/auth/verify-otp").contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("username", username, "otp", otp))))
                .andExpect(status().isOk());
    }

    private org.springframework.test.web.servlet.ResultActions signupRaw(
            String username, String email, String password, String userType, String country) throws Exception {
        return mvc.perform(post("/api/auth/signup").header("X-Country-Code", country)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(Map.of("username", username, "email", email,
                        "password", password, "userType", userType))));
    }

    private org.springframework.test.web.servlet.ResultActions login(String username, String password)
            throws Exception {
        return mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(body(Map.of("username", username, "password", password))));
    }

    private String loginToken(String username) throws Exception {
        MvcResult res = login(username, PASSWORD).andExpect(status().isOk()).andReturn();
        JsonNode node = json.readTree(res.getResponse().getContentAsString());
        assertThat(node.get("tokenType").asText()).isEqualTo("Bearer");
        return node.get("accessToken").asText();
    }

    private void createProduct(String auth, String name, double price, String category) throws Exception {
        mvc.perform(post("/api/products").header("Authorization", auth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(Map.of("name", name, "price", price, "category", category, "quantity", 5))))
                .andExpect(status().isCreated());
    }

    private String body(Map<String, ?> map) throws Exception {
        return json.writeValueAsString(map);
    }
}
