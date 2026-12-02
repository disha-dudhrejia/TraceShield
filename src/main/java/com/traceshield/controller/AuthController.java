
package com.traceshield.controller;

import com.traceshield.model.User;
import com.traceshield.repository.UserRepository;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import java.security.SecureRandom;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AuthController {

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
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthController(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/register")
    public String showRegisterPage() {
        return "register";
    }

    
@PostMapping("/register")
public String registerUser(
        @RequestParam String username,
        @RequestParam String email,
        @RequestParam String password,
        @RequestParam String confirmPassword,
       Model model, RedirectAttributes redirectAttributes) {

    username = username.trim();
    email = email.trim();

    if (userRepository.existsByUsername(username)) {
        model.addAttribute("error", "Username already exists!");
        return "register";
    }

    if (userRepository.existsByEmail(email)) {
        model.addAttribute("error", "Email already registered!");
        return "register";
    }

    if (username.length() < 3 || username.length() > 50
            || !email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")) {
        model.addAttribute("error", "Please enter valid details.");
        return "register";
    }

    if (password.length() < 8 || password.length() > 72) {
        model.addAttribute("error",
                "Password must be between 8 and 72 characters.");
        return "register";
    }

    if (!password.equals(confirmPassword)) {
        model.addAttribute("error", "Passwords do not match!");
        return "register";
    }

    User user = new User();
    user.setFullName(username);
    user.setUsername(username);
    user.setEmail(email);
    user.setPassword(passwordEncoder.encode(password));
    user.setRole("USER");

    // Generate and securely store recovery code
String recoveryCode = generateRecoveryCode();

user.setRecoveryCodeHash(
        passwordEncoder.encode(recoveryCode)
);

   userRepository.save(user);

redirectAttributes.addFlashAttribute("recoveryCode", recoveryCode);

return "redirect:/login?registered";
}

// Show Forgot Password Page
@GetMapping("/forgot-password")
public String showForgotPasswordPage() {
    return "forgot-password";
}

// Reset Password
@PostMapping("/forgot-password")
public String resetPassword(
        @RequestParam String username,
        @RequestParam String email,
        @RequestParam String recoveryCode,
        @RequestParam String newPassword,
        @RequestParam String confirmPassword,
        Model model) {

    username = username.trim();
    email = email.trim();
    recoveryCode = recoveryCode.trim();

    // Verify username and registered email
    User user = userRepository
            .findByUsernameAndEmail(username, email)
            .orElse(null);

    if (user == null || user.getRecoveryCodeHash() == null
            || !passwordEncoder.matches(
                    recoveryCode, user.getRecoveryCodeHash())) {

        model.addAttribute("error",
                "Invalid username, email or recovery code!");
        return "forgot-password";
    }

    // Validate new password
    if (newPassword.length() < 8 || newPassword.length() > 72) {
        model.addAttribute("error",
                "Password must be between 8 and 72 characters.");
        return "forgot-password";
    }

    if (!newPassword.equals(confirmPassword)) {
        model.addAttribute("error",
                "Passwords do not match!");
        return "forgot-password";
    }

    // Save new encrypted password
    user.setPassword(passwordEncoder.encode(newPassword));
    userRepository.save(user);

    model.addAttribute("success",
            "Password reset successfully! Please login.");

    return "forgot-password";
}

    @GetMapping("/login")
    public String showLoginPage() {
        return "login";
    }
}
