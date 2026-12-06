package com.sids.backend.config;

import com.sids.backend.model.User;
import com.sids.backend.repository.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner seedDefaultOperators(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            ensureUser(userRepository, passwordEncoder, "SOC Admin", "admin@sids.local", "admin123", "ADMIN");
            ensureUser(userRepository, passwordEncoder, "Security Analyst", "analyst@sids.local", "analyst123", "ANALYST");
        };
    }

    private void ensureUser(UserRepository repo, PasswordEncoder encoder,
                            String fullName, String email, String rawPassword, String role) {
        repo.findByEmail(email).ifPresentOrElse(existing -> {
            boolean changed = false;
            String pwd = existing.getPassword();
            if (pwd == null || !(pwd.startsWith("$2a$") || pwd.startsWith("$2b$") || pwd.startsWith("$2y$"))) {
                existing.setPassword(encoder.encode(rawPassword));
                changed = true;
            }
            if ("ADMIN".equalsIgnoreCase(role) && !"ADMIN".equalsIgnoreCase(existing.getRole())) {
                existing.setRole("ADMIN");
                changed = true;
            }
            if ("ADMIN".equalsIgnoreCase(role) && !existing.isActive()) {
                existing.setActive(true);
                changed = true;
            }
            if (changed) {
                repo.save(existing);
            }
        }, () -> repo.save(new User(fullName, email, encoder.encode(rawPassword), role)));
    }
}
