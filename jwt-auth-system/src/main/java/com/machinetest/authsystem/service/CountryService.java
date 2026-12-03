package com.machinetest.authsystem.service;

import com.machinetest.authsystem.config.AppProperties;
import com.machinetest.authsystem.exception.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Detects the caller's country from their IP address and blocks sign-up from
 * restricted countries (configured in {@code app.geo.blocked-countries}).
 * <p>
 * The lookup uses ip-api.com by default. When the request comes from a private /
 * loopback address (e.g. running locally), the lookup is made without an IP, which
 * makes the provider resolve the machine's own public IP - i.e. the user's current location.
 */
@Service
public class CountryService {

    private static final Logger log = LoggerFactory.getLogger(CountryService.class);
    public static final String OVERRIDE_HEADER = "X-Country-Code";

    private final RestClient restClient;
    private final AppProperties.Geo geo;
    private final Set<String> blocked;

    public CountryService(RestClient geoRestClient, AppProperties props) {
        this.restClient = geoRestClient;
        this.geo = props.geo();
        this.blocked = geo.blockedCountries().stream()
                .map(c -> c.trim().toUpperCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    /** Result of a lookup; {@code code} is ISO-3166 alpha-2, e.g. "IN". */
    public record CountryInfo(String code, String name) {
    }

    /**
     * Resolves the caller's country and throws 403 if it is restricted.
     *
     * @return the detected country (or UNKNOWN when fail-open is enabled and lookup failed)
     */
    public CountryInfo validateSignupAllowed(HttpServletRequest request) {
        CountryInfo country = resolve(request);

        if (country == null) {
            if (geo.failOpen()) {
                log.warn("Country could not be determined; allowing sign-up because app.geo.fail-open=true");
                return new CountryInfo(null, "Unknown");
            }
            throw ApiException.serviceUnavailable(
                    "Unable to verify your location right now. Please try again later.");
        }
        if (blocked.contains(country.code())) {
            throw ApiException.forbidden("Sign-up is not allowed from your country (" + country.name() + ")");
        }
        return country;
    }

    private CountryInfo resolve(HttpServletRequest request) {
        if (geo.allowHeaderOverride()) {
            String override = request.getHeader(OVERRIDE_HEADER);
            if (override != null && override.trim().matches("^[A-Za-z]{2}$")) {
                String code = override.trim().toUpperCase(Locale.ROOT);
                return new CountryInfo(code, code);
            }
        }
        return lookupByIp(clientIp(request));
    }

    @SuppressWarnings("unchecked")
    private CountryInfo lookupByIp(String ip) {
        // Private/loopback address -> let the provider use the caller's public IP.
        String ipPart = isPublic(ip) ? ip : "";
        String url = geo.lookupUrl().replace("{ip}", ipPart);
        try {
            Map<String, Object> body = restClient.get().uri(url).retrieve().body(Map.class);
            if (body != null && "success".equals(body.get("status")) && body.get("countryCode") != null) {
                return new CountryInfo(
                        body.get("countryCode").toString().toUpperCase(Locale.ROOT),
                        String.valueOf(body.getOrDefault("country", body.get("countryCode"))));
            }
            log.warn("Geo lookup returned no country for ip '{}': {}", ipPart, body);
        } catch (RestClientException ex) {
            log.warn("Geo lookup failed for ip '{}': {}", ipPart, ex.getMessage());
        }
        return null;
    }

    /** First address in X-Forwarded-For (when behind a proxy), otherwise the socket address. */
    static String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private static boolean isPublic(String ip) {
        if (ip == null || ip.isBlank() || !ip.matches("^[0-9a-fA-F:.]+$")) {
            return false;
        }
        try {
            InetAddress addr = InetAddress.getByName(ip); // literal IP only (validated above) - no DNS query
            return !(addr.isLoopbackAddress() || addr.isSiteLocalAddress()
                    || addr.isLinkLocalAddress() || addr.isAnyLocalAddress());
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
