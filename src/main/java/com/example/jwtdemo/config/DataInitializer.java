package com.example.jwtdemo.config;

import com.example.jwtdemo.model.Role;
import com.example.jwtdemo.model.User;
import com.example.jwtdemo.repository.UserRepository;
import com.example.jwtdemo.service.AuditLoggerService;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLoggerService auditLoggerService;

    // seed users on startup only
    @Override
    public void run(String... args) {
        // first check how many users are there in the db by count
        if (userRepository.count() == 0) {

            User user = User.builder()
                    .username("user")
                    .password(passwordEncoder.encode("user123"))
                    .role(Role.USER)
                    .isAccountNonLocked(true)
                    .failedAttempts(0)
                    .build();
            userRepository.save(user);

            User moderator = User.builder()
                    .username("moderator")
                    .password(passwordEncoder.encode("mod123"))
                    .role(Role.MODERATOR)
                    .isAccountNonLocked(true)
                    .failedAttempts(0)
                    .build();
            userRepository.save(moderator);

            User superAdmin = User.builder()
                    .username("admin")
                    .password(passwordEncoder.encode("admin123"))
                    .role(Role.SUPER_ADMIN)
                    .isAccountNonLocked(true)
                    .failedAttempts(0)
                    .build();
            userRepository.save(superAdmin);

            // Log seeding events
            auditLoggerService.log("DATABASE_SEEDING", "system", "Successfully seeded test users into the database",
                    "127.0.0.1");
        }
    }
}