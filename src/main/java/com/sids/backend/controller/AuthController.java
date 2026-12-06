package com.sids.backend.controller;

import com.sids.backend.model.AttackAlert;
import com.sids.backend.model.User;
import com.sids.backend.repository.AttackAlertRepository;
import com.sids.backend.repository.UserRepository;
import com.sids.backend.security.JwtService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*")
public class AuthController {

    private final UserRepository userRepository;
    private final AttackAlertRepository alertRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthController(UserRepository userRepository,
                          AttackAlertRepository alertRepository,
                          PasswordEncoder passwordEncoder,
                          JwtService jwtService) {
        this.userRepository = userRepository;
        this.alertRepository = alertRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("status", "UP");
        res.put("totalUsers", userRepository.count());
        res.put("securityEnabled", true);
        return ResponseEntity.ok(res);
    }

    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> register(@RequestBody Map<String, String> body) {
        String fullName = body.getOrDefault("fullName", "").trim();
        String email = body.getOrDefault("email", "").trim().toLowerCase();
        String password = body.getOrDefault("password", "").trim();

        if (fullName.isEmpty() || email.isEmpty() || password.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "All fields are required."));
        }

        if (userRepository.existsByEmail(email)) {
            return ResponseEntity.badRequest().body(Map.of("message", "Email already registered."));
        }

        String role = email.equalsIgnoreCase("admin@sids.local") ? "ADMIN" : "ANALYST";
        String hashedPassword = passwordEncoder.encode(password);
        User saved = userRepository.save(new User(fullName, email, hashedPassword, role));
        String token = jwtService.generateToken(saved.getEmail(), saved.getRole());

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("message", "Registration successful!");
        res.put("token", token);
        res.put("user", saved);
        return ResponseEntity.ok(res);
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody Map<String, String> body) {
        String email = body.getOrDefault("email", "").trim().toLowerCase();
        String password = body.getOrDefault("password", "").trim();

        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Invalid email or password."));
        }

        User user = userOpt.get();
        if (!user.isActive()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("message", "Your account has been suspended by the SOC Administrator."));
        }

        String stored = user.getPassword();
        boolean isBcrypt = stored != null && (stored.startsWith("$2a$") || stored.startsWith("$2b$") || stored.startsWith("$2y$"));

        boolean matched;
        if (isBcrypt) {
            matched = passwordEncoder.matches(password, stored);
        } else {
            matched = stored != null && stored.equals(password);
            if (matched) {
                user.setPassword(passwordEncoder.encode(password));
                user = userRepository.save(user);
            }
        }

        if (!matched) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Invalid email or password."));
        }

        String token = jwtService.generateToken(user.getEmail(), user.getRole());
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("message", "Login successful!");
        res.put("token", token);
        res.put("user", user);
        return ResponseEntity.ok(res);
    }

    @GetMapping("/users")
    public ResponseEntity<List<Map<String, Object>>> allUsers() {
        List<AttackAlert> allAlerts = alertRepository.findAll();
        Map<String, Long> alertCountByUser = new HashMap<>();
        for (AttackAlert alert : allAlerts) {
            String email = alert.getDetectedByEmail();
            if (email != null) {
                alertCountByUser.merge(email.toLowerCase(), 1L, Long::sum);
            }
        }

        List<Map<String, Object>> result = new ArrayList<>();
        for (User u : userRepository.findAll()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", u.getId());
            item.put("fullName", u.getFullName());
            item.put("email", u.getEmail());
            item.put("role", u.getRole());
            item.put("active", u.isActive());
            item.put("alertsReported", alertCountByUser.getOrDefault(u.getEmail().toLowerCase(), 0L));
            result.add(item);
        }
        return ResponseEntity.ok(result);
    }

    @PostMapping("/users/{id}/toggle-status")
    public ResponseEntity<Map<String, Object>> toggleUserStatus(@PathVariable Long id, Authentication authentication) {
        Optional<User> userOpt = userRepository.findById(id);
        if (userOpt.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        User target = userOpt.get();
        if (authentication != null && target.getEmail().equalsIgnoreCase(authentication.getName())) {
            return ResponseEntity.badRequest().body(Map.of("message", "You cannot suspend your own active admin account."));
        }
        target.setActive(!target.isActive());
        userRepository.save(target);
        return ResponseEntity.ok(Map.of(
                "message", target.getEmail() + (target.isActive() ? " activated." : " suspended."),
                "id", target.getId(),
                "active", target.isActive()
        ));
    }

    @PostMapping("/users/{id}/role")
    public ResponseEntity<Map<String, Object>> updateUserRole(
            @PathVariable Long id,
            @RequestParam("role") String role,
            Authentication authentication) {
        Optional<User> userOpt = userRepository.findById(id);
        if (userOpt.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        String normalizedRole = role.trim().toUpperCase();
        if (!"ADMIN".equals(normalizedRole) && !"ANALYST".equals(normalizedRole)) {
            return ResponseEntity.badRequest().body(Map.of("message", "Role must be ANALYST or ADMIN."));
        }
        User target = userOpt.get();
        if (authentication != null && target.getEmail().equalsIgnoreCase(authentication.getName()) && !"ADMIN".equals(normalizedRole)) {
            return ResponseEntity.badRequest().body(Map.of("message", "You cannot demote your own admin session."));
        }
        target.setRole(normalizedRole);
        userRepository.save(target);
        return ResponseEntity.ok(Map.of(
                "message", target.getEmail() + " role updated to " + normalizedRole + ".",
                "id", target.getId(),
                "role", normalizedRole
        ));
    }

    @DeleteMapping("/users/{id}")
    public ResponseEntity<Map<String, Object>> deleteUser(@PathVariable Long id, Authentication authentication) {
        Optional<User> userOpt = userRepository.findById(id);
        if (userOpt.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        User target = userOpt.get();
        if (authentication != null && target.getEmail().equalsIgnoreCase(authentication.getName())) {
            return ResponseEntity.badRequest().body(Map.of("message", "You cannot delete your own active admin account."));
        }
        userRepository.delete(target);
        return ResponseEntity.ok(Map.of("message", "User " + target.getEmail() + " removed."));
    }

    @PostMapping("/change-password")
    public ResponseEntity<Map<String, Object>> changePassword(
            @RequestBody Map<String, String> body,
            Authentication authentication) {
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Please sign in first."));
        }
        String currentPassword = body.getOrDefault("currentPassword", "").trim();
        String newPassword = body.getOrDefault("newPassword", "").trim();
        if (currentPassword.isEmpty() || newPassword.length() < 4) {
            return ResponseEntity.badRequest().body(Map.of("message", "New password must be at least 4 characters."));
        }

        Optional<User> userOpt = userRepository.findByEmail(authentication.getName());
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "User account not found."));
        }
        User user = userOpt.get();
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", "Current password is incorrect."));
        }

        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        return ResponseEntity.ok(Map.of("message", "Password updated securely."));
    }
}
