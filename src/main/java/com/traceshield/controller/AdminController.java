
package com.traceshield.controller;

import com.traceshield.service.PdfReportService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import java.nio.charset.StandardCharsets;

import com.traceshield.model.AdminActivityLog;
import com.traceshield.model.ScanHistory;
import com.traceshield.model.User;
import java.util.List;
import com.traceshield.repository.UserRepository;
import com.traceshield.repository.ScanHistoryRepository;
import com.traceshield.repository.AdminActivityLogRepository;
import com.traceshield.service.AdminActivityLogService;

import java.security.Principal;

import org.springframework.security.crypto.password.PasswordEncoder;
import java.security.SecureRandom;

import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AdminController {

    private final UserRepository userRepository;
    private final ScanHistoryRepository scanHistoryRepository;
    private final AdminActivityLogRepository activityLogRepository;
    private final AdminActivityLogService activityLogService;
    private final PdfReportService pdfReportService;
    private final PasswordEncoder passwordEncoder;

    public AdminController(
            UserRepository userRepository,
            ScanHistoryRepository scanHistoryRepository,
            AdminActivityLogRepository activityLogRepository,
            AdminActivityLogService activityLogService,
            PdfReportService pdfReportService,
        PasswordEncoder passwordEncoder) {

        this.userRepository = userRepository;
        this.scanHistoryRepository = scanHistoryRepository;
        this.activityLogRepository = activityLogRepository;
        this.activityLogService = activityLogService;
        this.pdfReportService = pdfReportService;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/admin")
    public String adminDashboard(Model model) {
        loadAdminData(model);
        return "admin";
    }

    @GetMapping("/admin/users")
    public String manageUsers(Model model) {
        loadAdminData(model);
        return "admin";
    }

    private void loadAdminData(Model model) {
        model.addAttribute("totalUsers", userRepository.count());
        model.addAttribute("totalScans", scanHistoryRepository.count());
        model.addAttribute("users", userRepository.findAll());
        model.addAttribute("activityLogs",
                activityLogRepository.findAllByOrderByActivityDateDesc());
    }
    // Generate a secure recovery code
private static final String RECOVERY_CHARACTERS =
        "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

private String generateRecoveryCode() {

    SecureRandom random = new SecureRandom();
    StringBuilder code = new StringBuilder();

    for (int i = 0; i < 12; i++) {
        code.append(RECOVERY_CHARACTERS.charAt(
                random.nextInt(RECOVERY_CHARACTERS.length())));
    }

    return code.toString();
}
    // Edit user details
    @PostMapping("/admin/users/{id}/edit")
    public String editUser(
            @PathVariable Long id,
            @RequestParam String fullName,
            @RequestParam String username,
            @RequestParam String email,
            Principal principal,
            RedirectAttributes redirectAttributes) {

        User user = userRepository.findById(id).orElse(null);

        if (user == null) {
            redirectAttributes.addFlashAttribute("errorMessage",
                    "User not found.");
            return "redirect:/admin/users";
        }

        fullName = fullName.trim();
        username = username.trim();
        email = email.trim();

        if (fullName.isBlank() || username.length() < 3
                || username.length() > 50
                || !email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")) {

            redirectAttributes.addFlashAttribute("errorMessage",
                    "Please enter valid user details.");
            return "redirect:/admin/users";
        }

        User existingUsername =
                userRepository.findByUsername(username).orElse(null);

        User existingEmail =
                userRepository.findByEmail(email).orElse(null);

        if ((existingUsername != null
                && !existingUsername.getId().equals(id))
                || (existingEmail != null
                && !existingEmail.getId().equals(id))) {

            redirectAttributes.addFlashAttribute("errorMessage",
                    "Username or email already exists.");
            return "redirect:/admin/users";
        }

        user.setFullName(fullName);
        user.setUsername(username);
        user.setEmail(email);

        userRepository.save(user);

        activityLogService.logActivity(
                principal.getName(),
                "Edited user details",
                username,
                "SUCCESS");

        redirectAttributes.addFlashAttribute("successMessage",
                "User details updated successfully.");

        return "redirect:/admin/users";
    }

    // Delete user while preserving scan history
    @PostMapping("/admin/users/{id}/delete")
    @Transactional
    public String deleteUser(
            @PathVariable Long id,
            Principal principal,
            RedirectAttributes redirectAttributes) {

        User user = userRepository.findById(id).orElse(null);

        if (user == null) {
            redirectAttributes.addFlashAttribute("errorMessage",
                    "User not found.");
            return "redirect:/admin/users";
        }

        if (user.getUsername().equals(principal.getName())
                || "ADMIN".equalsIgnoreCase(user.getRole())) {

            redirectAttributes.addFlashAttribute("errorMessage",
                    "You cannot delete your own or an admin account.");
            return "redirect:/admin/users";
        }

        String targetUsername = user.getUsername();

        scanHistoryRepository.unlinkScansByUserId(id);
        userRepository.delete(user);

        activityLogService.logActivity(
                principal.getName(),
                "Deleted user",
                targetUsername,
                "SUCCESS");

        redirectAttributes.addFlashAttribute("successMessage",
                "User deleted successfully. Scan history was preserved.");

        return "redirect:/admin/users";
    }

    // Activate or deactivate a user
    @PostMapping("/admin/users/{id}/toggle-status")
    public String toggleUserStatus(
            @PathVariable Long id,
            Principal principal,
            RedirectAttributes redirectAttributes) {

        User user = userRepository.findById(id).orElse(null);

        if (user == null) {
            redirectAttributes.addFlashAttribute("errorMessage",
                    "User not found.");
            return "redirect:/admin/users";
        }

        if ("ADMIN".equalsIgnoreCase(user.getRole())) {
            redirectAttributes.addFlashAttribute("errorMessage",
                    "Admin accounts cannot be deactivated.");
            return "redirect:/admin/users";
        }

        user.setActive(!user.isActive());
        userRepository.save(user);

        String activity = user.isActive()
                ? "Activated user"
                : "Deactivated user";

        activityLogService.logActivity(
                principal.getName(),
                activity,
                user.getUsername(),
                "SUCCESS");

        redirectAttributes.addFlashAttribute("successMessage",
                "User status updated successfully.");

        return "redirect:/admin/users";
    }

    // Regenerate user recovery code
@PostMapping("/admin/users/{id}/regenerate-recovery-code")
public String regenerateRecoveryCode(
        @PathVariable Long id,
@RequestParam(required = false) boolean identityVerified,        Principal principal,
        RedirectAttributes redirectAttributes) {

    User user = userRepository.findById(id).orElse(null);

    if (user == null) {
        redirectAttributes.addFlashAttribute(
                "errorMessage", "User not found.");
        return "redirect:/admin/users";
    }

    if ("ADMIN".equalsIgnoreCase(user.getRole())) {
        redirectAttributes.addFlashAttribute(
                "errorMessage",
                "Recovery code regeneration is not allowed for admin accounts.");
        return "redirect:/admin/users";
    }

   if (!identityVerified) {
    redirectAttributes.addFlashAttribute(
            "errorMessage",
            "Please confirm that the user's identity has been verified.");
    return "redirect:/admin/users";
}
    String newRecoveryCode = generateRecoveryCode();

    user.setRecoveryCodeHash(
            passwordEncoder.encode(newRecoveryCode));

    userRepository.save(user);

    activityLogService.logActivity(
            principal.getName(),
            "Regenerated recovery code",
            user.getUsername(),
            "SUCCESS");

    redirectAttributes.addFlashAttribute(
            "newRecoveryCode", newRecoveryCode);

    redirectAttributes.addFlashAttribute(
            "recoveryCodeUsername", user.getUsername());

    return "redirect:/admin/users";
}
    @GetMapping("/admin/export/users")
public ResponseEntity<byte[]> exportUsersCsv() {

    List<User> users = userRepository.findAll();

    StringBuilder csv = new StringBuilder();

    csv.append("ID,Full Name,Username,Email,Role,Active\n");

    for (User user : users) {

        csv.append(user.getId()).append(",")
           .append("\"").append(user.getFullName()).append("\",")
           .append("\"").append(user.getUsername()).append("\",")
           .append("\"").append(user.getEmail()).append("\",")
           .append(user.getRole()).append(",")
           .append(user.isActive())
           .append("\n");
    }

    byte[] csvBytes = csv.toString()
            .getBytes(StandardCharsets.UTF_8);

    return ResponseEntity.ok()
            .header(HttpHeaders.CONTENT_DISPOSITION,
                    "attachment; filename=traceshield_users.csv")
            .contentType(MediaType.parseMediaType("text/csv"))
            .body(csvBytes);
}
@GetMapping("/admin/export/activity-logs")
public ResponseEntity<byte[]> exportActivityLogs() throws Exception {

    List<AdminActivityLog> logs =
            activityLogRepository.findAllByOrderByActivityDateDesc();

    byte[] pdf = pdfReportService.generateActivityLogReport(logs);

    return ResponseEntity.ok()
            .header(HttpHeaders.CONTENT_DISPOSITION,
                    "attachment; filename=traceshield_activity_logs.pdf")
            .contentType(MediaType.APPLICATION_PDF)
            .body(pdf);
}
@GetMapping("/admin/export/scan-statistics")
public ResponseEntity<byte[]> exportScanStatistics() throws Exception {

    List<ScanHistory> scans =
            scanHistoryRepository.findAllByOrderByScannedAtDesc();

    byte[] pdf = pdfReportService.generateScanStatisticsReport(
            userRepository.count(),
            scans
    );

    return ResponseEntity.ok()
            .header(HttpHeaders.CONTENT_DISPOSITION,
                    "attachment; filename=traceshield_scan_statistics.pdf")
            .contentType(MediaType.APPLICATION_PDF)
            .body(pdf);
}
}
