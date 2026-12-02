
package com.traceshield.service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.stereotype.Service;

@Service
public class SecurityAssessmentService {

    public Map<String, String> assessWebsite(String websiteUrl) {
        Map<String, String> results = new LinkedHashMap<>();

        try {
            URI uri = URI.create(websiteUrl.trim());
            String scheme = uri.getScheme();

            if (!"https".equalsIgnoreCase(scheme)
                    && !"http".equalsIgnoreCase(scheme)) {
                results.put("Error", "Only HTTP or HTTPS URLs are allowed.");
                return results;
            }

            if (uri.getHost() == null || uri.getUserInfo() != null) {
                results.put("Error", "Please enter a valid website URL.");
                return results;
            }

            // Avoid scanning local or private network addresses.
            String host = uri.getHost().toLowerCase();

            if (host.equals("localhost")
                    || host.endsWith(".localhost")
                    || host.equals("127.0.0.1")
                    || host.equals("::1")
                    || host.startsWith("10.")
                    || host.startsWith("192.168.")
                    || host.startsWith("169.254.")
                    || host.matches("172\\.(1[6-9]|2[0-9]|3[01])\\..*")) {
                results.put("Error",
                        "Local and private network addresses are not allowed.");
                return results;
            }

            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(5))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .build();

            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(10))
                    .header("User-Agent", "TraceShield-SecurityAssessment/1.0")
                    .method("HEAD", HttpRequest.BodyPublishers.noBody())
                    .build();

            HttpResponse<Void> response = client.send(
                    request, HttpResponse.BodyHandlers.discarding());

            results.put("HTTP Status",
                    String.valueOf(response.statusCode()));

            checkHeader(results, response, "Content-Security-Policy",
                    "Content Security Policy (CSP)");

            checkHeader(results, response, "Strict-Transport-Security",
                    "HTTP Strict Transport Security (HSTS)");

            checkHeader(results, response, "X-Content-Type-Options",
                    "X-Content-Type-Options");

            checkHeader(results, response, "Referrer-Policy",
                    "Referrer Policy");

            checkHeader(results, response, "Permissions-Policy",
                    "Permissions Policy");

            checkHeader(results, response, "X-Frame-Options",
                        "X-Frame-Options");

                checkHeader(results, response, "Cross-Origin-Opener-Policy",
                         "Cross-Origin-Opener-Policy (COOP)");

checkHeader(results, response, "Cross-Origin-Resource-Policy",
        "Cross-Origin-Resource-Policy (CORP)");

checkHeader(results, response, "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Embedder-Policy (COEP)");

checkHeader(results, response, "X-Permitted-Cross-Domain-Policies",
        "X-Permitted-Cross-Domain-Policies");

            results.put("HTTPS",
                    "https".equalsIgnoreCase(scheme) ? "YES" : "NO");

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            results.put("Error", "Assessment was interrupted.");
        } catch (Exception e) {
            results.put("Error",
                    "Could not assess this URL. Check the URL and try again.");
        }

        return results;
    }

    private void checkHeader(
            Map<String, String> results,
            HttpResponse<?> response,
            String headerName,
            String displayName) {

        String value = response.headers()
                .firstValue(headerName)
                .orElse(null);

        results.put(displayName,
                value == null || value.isBlank()
                        ? "MISSING"
                        : "PRESENT");
    }
}
