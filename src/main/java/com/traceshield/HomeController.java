
package com.traceshield;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.traceshield.model.ScanHistory;
import com.traceshield.model.User;

import com.traceshield.repository.ScanHistoryRepository;
import com.traceshield.repository.UserRepository;

import com.traceshield.service.PdfReportService;
import com.traceshield.service.SecurityAssessmentService;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Controller
public class HomeController {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private PdfReportService pdfReportService;

    @Autowired
    private SecurityAssessmentService securityAssessmentService;

    @Autowired
    private ScanHistoryRepository scanHistoryRepository;

    @Autowired
    private UserRepository userRepository;


    // Check whether logged-in user is ADMIN
    private boolean isAdmin(Authentication authentication) {

        return authentication != null
                && authentication.getAuthorities().stream()
                .anyMatch(authority ->
                        authority.getAuthority().equals("ROLE_ADMIN"));
    }


    // Fetch logged-in user's profile
    private void addUserProfile(
            Model model,
            Authentication authentication) {

        if (authentication == null) {
            return;
        }

        userRepository.findByUsername(authentication.getName())
                .ifPresent(user -> {

                    model.addAttribute(
                            "profileFullName",
                            user.getFullName()
                    );

                    model.addAttribute(
                            "profileUsername",
                            user.getUsername()
                    );

                    model.addAttribute(
                            "profileEmail",
                            user.getEmail()
                    );

                    model.addAttribute(
                            "profileRole",
                            user.getRole()
                    );
                });
    }


    // Fetch scans according to logged-in user's role
    private List<ScanHistory> getVisibleScans(
            Authentication authentication) {

        if (isAdmin(authentication)) {

            // Admin gets all users' scans
            return scanHistoryRepository
                    .findAllByOrderByScannedAtDesc();
        }

        // Normal user gets only their own scans
        return scanHistoryRepository
                .findByUser_UsernameOrderByScannedAtDesc(
                        authentication.getName()
                );
    }


    // Dashboard statistics according to role
    private void addDashboardData(
            Model model,
            Authentication authentication) {

        boolean admin = isAdmin(authentication);

        List<ScanHistory> scans =
                getVisibleScans(authentication);

        long totalAssessments = scans.size();

        long savedReports = scans.stream()
                .filter(ScanHistory::isPdfDownloaded)
                .count();

        long lowCount = scans.stream()
                .filter(scan -> "Low".equals(scan.getRiskLevel()))
                .count();

        long mediumCount = scans.stream()
                .filter(scan -> "Medium".equals(scan.getRiskLevel()))
                .count();

        long highCount = scans.stream()
                .filter(scan -> "High".equals(scan.getRiskLevel()))
                .count();

        long criticalCount = scans.stream()
                .filter(scan -> "Critical".equals(scan.getRiskLevel()))
                .count();

        List<ScanHistory> recentScans = scans.stream()
                .limit(5)
                .toList();

        model.addAttribute("totalAssessments", totalAssessments);
        model.addAttribute("savedReports", savedReports);

        model.addAttribute("lowCount", lowCount);
        model.addAttribute("mediumCount", mediumCount);
        model.addAttribute("highCount", highCount);
        model.addAttribute("criticalCount", criticalCount);

        model.addAttribute("recentScans", recentScans);

        model.addAttribute("isAdmin", admin);

        // Admin gets registered users' details
        if (admin) {

            model.addAttribute(
                    "allUsers",
                    userRepository.findAll()
            );

            model.addAttribute(
                    "totalUsers",
                    userRepository.count()
            );

        } else {

            model.addAttribute("allUsers", List.of());
            model.addAttribute("totalUsers", 0);
        }
    }


    // Dashboard
    @GetMapping("/")
    public String home(
            Model model,
            Authentication authentication) {

        addUserProfile(model, authentication);

        addDashboardData(model, authentication);

        return "index";
    }


    // Website assessment
    @PostMapping("/assess")
    public String assess(
            @RequestParam("website") String website,
            Model model,
            Authentication authentication,
            RedirectAttributes redirectAttributes) {

        Map<String, String> results =
                securityAssessmentService.assessWebsite(website);

        // Stop if assessment fails
        if (results.containsKey("Error")) {

            redirectAttributes.addFlashAttribute("website", website);
            redirectAttributes.addFlashAttribute("results", results);

            redirectAttributes.addFlashAttribute(
                    "assessmentError",
                    results.get("Error")
            );

            redirectAttributes.addFlashAttribute(
                    "activeSection",
                    "scanner"
            );

            return "redirect:/";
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


        // Risk classification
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


        // Generate recommendations
        Map<String, String> recommendations =
                new LinkedHashMap<>();

        for (String header : headers) {

            if ("MISSING".equals(results.get(header))) {

                switch (header) {

                    case "Content Security Policy (CSP)" ->
                            recommendations.put(
                                    header,
                                    "Review and configure a CSP suitable for the website."
                            );

                    case "HTTP Strict Transport Security (HSTS)" ->
                            recommendations.put(
                                    header,
                                    "For HTTPS websites, review whether HSTS is appropriate."
                            );

                    case "X-Content-Type-Options" ->
                            recommendations.put(
                                    header,
                                    "Consider setting X-Content-Type-Options: nosniff."
                            );

                    case "Referrer Policy" ->
                            recommendations.put(
                                    header,
                                    "Choose a Referrer-Policy suitable for the website."
                            );

                    case "Permissions Policy" ->
                            recommendations.put(
                                    header,
                                    "Restrict browser features to those the website needs."
                            );

                    case "X-Frame-Options" ->
        recommendations.put(
                header,
                "Consider setting X-Frame-Options to help prevent clickjacking."
        );

case "Cross-Origin-Opener-Policy (COOP)" ->
        recommendations.put(
                header,
                "Review whether Cross-Origin-Opener-Policy is needed to isolate browsing contexts."
        );

case "Cross-Origin-Resource-Policy (CORP)" ->
        recommendations.put(
                header,
                "Review whether Cross-Origin-Resource-Policy is appropriate for your resources."
        );

case "Cross-Origin-Embedder-Policy (COEP)" ->
        recommendations.put(
                header,
                "Review whether Cross-Origin-Embedder-Policy is required for cross-origin isolation."
        );

case "X-Permitted-Cross-Domain-Policies" ->
        recommendations.put(
                header,
                "If legacy Adobe integrations are not needed, consider restricting cross-domain policy files."
        );
                }
            }
        }


        // Find currently logged-in user
        User currentUser = userRepository
                .findByUsername(authentication.getName())
                .orElseThrow(() ->
                        new ResponseStatusException(
                                HttpStatus.UNAUTHORIZED,
                                "Logged-in user not found"
                        )
                );


        // Save scan history with user
        ScanHistory history = new ScanHistory();

        history.setWebsite(website);
        history.setSecurityScore(score);
        history.setRiskLevel(riskLevel);
        history.setScannedAt(LocalDateTime.now());

        // Associate scan with logged-in user
        history.setUser(currentUser);

        try {

            history.setResultsJson(
                    objectMapper.writeValueAsString(results)
            );

        } catch (JsonProcessingException e) {

            redirectAttributes.addFlashAttribute(
                    "website",
                    website
            );

            redirectAttributes.addFlashAttribute(
                    "assessmentError",
                    "Assessment results could not be saved."
            );

            redirectAttributes.addFlashAttribute(
                    "activeSection",
                    "scanner"
            );

            return "redirect:/";
        }


        // Save scan only once
        scanHistoryRepository.save(history);


        // Redirect after successful assessment
        redirectAttributes.addFlashAttribute("website", website);
        redirectAttributes.addFlashAttribute("results", results);
        redirectAttributes.addFlashAttribute("securityScore", score);
        String securityGrade;

if (score >= 90) {
    securityGrade = "A";
} else if (score >= 80) {
    securityGrade = "B";
} else if (score >= 70) {
    securityGrade = "C";
} else if (score >= 50) {
    securityGrade = "D";
} else {
    securityGrade = "F";
}

redirectAttributes.addFlashAttribute("securityGrade", securityGrade);
        redirectAttributes.addFlashAttribute("riskLevel", riskLevel);
        redirectAttributes.addFlashAttribute(
                "recommendations",
                recommendations
        );

        redirectAttributes.addFlashAttribute(
                "riskSummary",
                "Review the reported headers and their recommendations."
        );

        redirectAttributes.addFlashAttribute(
                "activeSection",
                "scanner"
        );

        return "redirect:/";
    }


    // Scan history page
    @GetMapping("/history")
    public String history(
            Model model,
            Authentication authentication) {

        addUserProfile(model, authentication);
        addDashboardData(model, authentication);

        // Admin: all scans
        // User: only their scans
        model.addAttribute(
                "scanHistory",
                getVisibleScans(authentication)
        );

        return "history";
    }


    // Download PDF report
    @GetMapping("/history/{id}/report")
    public ResponseEntity<byte[]> downloadReport(
            @PathVariable Long id,
            Authentication authentication) throws IOException {

        ScanHistory scan = scanHistoryRepository.findByIdWithUser(id)
        .orElseThrow(() ->
                new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Scan history not found"
                )
        );


        // Security check: Only ADMIN or scan owner can download
        if (!isAdmin(authentication)) {

            if (scan.getUser() == null
                    || !scan.getUser().getUsername()
                    .equals(authentication.getName())) {

                throw new ResponseStatusException(
                        HttpStatus.FORBIDDEN,
                        "You are not allowed to download this report."
                );
            }
        }


        byte[] pdf =
                pdfReportService.generateReport(scan);


        // Count report only once
        if (!scan.isPdfDownloaded()) {

            scan.setPdfDownloaded(true);

            scanHistoryRepository.save(scan);
        }


        return ResponseEntity.ok()
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=traceshield-report-" + id + ".pdf"
                )
                .contentType(MediaType.APPLICATION_PDF)
                .contentLength(pdf.length)
                .body(pdf);
    }
}
