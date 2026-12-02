
package com.traceshield;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.traceshield.model.ScanHistory;
import com.traceshield.model.User;

import com.traceshield.repository.ScanHistoryRepository;
import com.traceshield.repository.UserRepository;

import com.traceshield.service.SecurityAssessmentService;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class SecurityApiController {

    private final SecurityAssessmentService securityAssessmentService;
    private final ScanHistoryRepository scanHistoryRepository;
    private final UserRepository userRepository;

    // ObjectMapper is created locally; Spring bean injection is not required.
    private final ObjectMapper objectMapper = new ObjectMapper();

    public SecurityApiController(
            SecurityAssessmentService securityAssessmentService,
            ScanHistoryRepository scanHistoryRepository,
            UserRepository userRepository) {

        this.securityAssessmentService = securityAssessmentService;
        this.scanHistoryRepository = scanHistoryRepository;
        this.userRepository = userRepository;
    }

    @PostMapping("/assess")
    public ResponseEntity<Map<String, Object>> assessWebsite(
            @RequestBody Map<String, String> request,
            Authentication authentication) {

        String website = request.get("url");

        if (website == null || website.isBlank()) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", "Website URL is required.")
            );
        }

        Map<String, String> results =
                securityAssessmentService.assessWebsite(website);

        if (results.containsKey("Error")) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", results.get("Error"))
            );
        }

        String[] headers = {
            "Content Security Policy (CSP)",
            "HTTP Strict Transport Security (HSTS)",
            "X-Content-Type-Options",
            "Referrer Policy",
            "Permissions Policy",
            "X-Frame-Options",
            "Cross-Origin-Opener-Policy (COOP)",
            "Cross-Origin-Resource-Policy (CORP)",
            "Cross-Origin-Embedder-Policy (COEP)",
            "X-Permitted-Cross-Domain-Policies"
        };

        int score = 0;

        if ("YES".equals(results.get("HTTPS"))) {
            score += 20;
        }

        for (String header : headers) {
            if ("PRESENT".equals(results.get(header))) {
                score += 8;
            }
        }

        score = Math.min(score, 100);

        String grade;

        if (score >= 90) {
            grade = "A";
        } else if (score >= 80) {
            grade = "B";
        } else if (score >= 70) {
            grade = "C";
        } else if (score >= 50) {
            grade = "D";
        } else {
            grade = "F";
        }

        String riskLevel;

        if (score >= 80) {
            riskLevel = "Low";
        } else if (score >= 50) {
            riskLevel = "Medium";
        } else if (score >= 20) {
            riskLevel = "High";
        } else {
            riskLevel = "Critical";
        }

        Map<String, String> recommendations =
                new LinkedHashMap<>();

        for (String header : headers) {

            if ("MISSING".equals(results.get(header))) {

                recommendations.put(
                        header,
                        "Review and configure this security header according to your website's requirements."
                );
            }
        }

        if (authentication == null || !authentication.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Please log in to use the API."));
        }

        User currentUser = userRepository
                .findByUsername(authentication.getName())
                .orElseThrow(() ->
                        new org.springframework.web.server.ResponseStatusException(
                                HttpStatus.UNAUTHORIZED,
                                "Logged-in user not found"
                        )
                );

        ScanHistory history = new ScanHistory();

        history.setWebsite(website);
        history.setSecurityScore(score);
        history.setRiskLevel(riskLevel);
        history.setScannedAt(LocalDateTime.now());
        history.setUser(currentUser);

        try {
            history.setResultsJson(
                    objectMapper.writeValueAsString(results)
            );

            scanHistoryRepository.save(history);

        } catch (JsonProcessingException e) {

            return ResponseEntity.status(
                    HttpStatus.INTERNAL_SERVER_ERROR
            ).body(Map.of(
                    "error",
                    "Assessment results could not be saved."
            ));
        }

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("website", website);
        response.put("securityScore", score);
        response.put("securityGrade", grade);
        response.put("riskLevel", riskLevel);
        response.put("assessmentResults", results);
        response.put("recommendations", recommendations);

        return ResponseEntity.ok(response);
    }
}
