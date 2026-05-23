package com.example.jwtdemo.controller;

import com.example.jwtdemo.dto.ApiResponse;
import com.example.jwtdemo.model.AuditLog;
import com.example.jwtdemo.model.User;
import com.example.jwtdemo.repository.AuditLogRepository;
import com.example.jwtdemo.repository.UserRepository;
import com.example.jwtdemo.service.AuditLoggerService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;

import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class TestController {

    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final AuditLoggerService auditLoggerService;

    @GetMapping("/profile")
    @PreAuthorize("hasAnyRole('USER', 'MODERATOR', 'SUPER_ADMIN')")
    public ResponseEntity<ApiResponse<?>> getProfile() {
        Map<String, String> data = Map.of("allowedRoles", "USER, MODERATOR, SUPER_ADMIN", "content",
                "This profile information is secure and role-authorized.");
        return ResponseEntity.ok(ApiResponse.success(data, "Successfully retrieved profile details"));
    }

    @GetMapping("/moderator/moderate")
    @PreAuthorize("hasRole('MODERATOR')")
    public ResponseEntity<ApiResponse<?>> moderate() {
        Map<String, String> data = Map.of("action", "Moderate Content", "status", "Authorized Access Granted");
        return ResponseEntity.ok(ApiResponse.success(data, "Moderation content loaded successfully"));
    }

    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<ApiResponse<List<User>>> getAllUsers() {
        List<User> users = userRepository.findAll();
        return ResponseEntity.ok(ApiResponse.success(users, "Successfully retrieved user list"));
    }

    @PostMapping("/admin/unlock/{username}")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<ApiResponse<?>> unlockUser(@PathVariable String username, HttpServletRequest request) {

        Optional<User> userOpt = userRepository.findByUsername(username);
        if (userOpt.isEmpty()) {
            return ResponseEntity.badRequest().body(ApiResponse.error("User not found"));
        }

        User user = userOpt.get();
        user.setAccountNonLocked(true);
        user.setFailedAttempts(0);
        userRepository.save(user);

        auditLoggerService.log("ACCOUNT_UNLOCKED", username, "Account unlocked by Super Admin",
                request.getRemoteAddr());

        Map<String, String> data = Map.of("unlockedUser", username);
        return ResponseEntity.ok(ApiResponse.success(data, "Account unlocked successfully for user: " + username));
    }

    @GetMapping("/admin/audit-logs")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<ApiResponse<List<AuditLog>>> getAuditLogs() {
        List<AuditLog> logs = auditLogRepository.findAll(
                Sort.by(Sort.Direction.DESC, "id"));

        return ResponseEntity.ok(
                ApiResponse.success(logs, "Successfully retrieved audit logs"));
    }
}
