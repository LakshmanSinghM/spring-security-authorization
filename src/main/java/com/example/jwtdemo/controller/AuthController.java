package com.example.jwtdemo.controller;

import com.example.jwtdemo.config.JWTUtils;
import com.example.jwtdemo.dto.ApiResponse;
import com.example.jwtdemo.dto.AuthRequest;
import com.example.jwtdemo.dto.RegisterRequest;
import com.example.jwtdemo.model.User;
import com.example.jwtdemo.repository.UserRepository;
import com.example.jwtdemo.service.AuditLoggerService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping
@RequiredArgsConstructor
public class AuthController {

        private final AuthenticationManager authenticationManager;
        private final UserRepository userRepository;
        private final PasswordEncoder passwordEncoder;
        private final JWTUtils jwtUtils;
        private final AuditLoggerService auditLoggerService;

        // later , keep the hardcoded endpoints , messages and event types in a seperate
        // class and then use that to keep the things reusable

        // add refresh token endpoint later

        @PostMapping("/register")
        public ResponseEntity<ApiResponse<?>> register(@Valid @RequestBody RegisterRequest registerRequest,
                        HttpServletRequest request) {

                String ip = request.getRemoteAddr();

                if (userRepository.findByUsername(registerRequest.getUsername()).isPresent()) {

                        auditLoggerService.log("REGISTRATION_FAILED", registerRequest.getUsername(),
                                        "Failed registration: username already exists", ip);

                        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                                        .body(ApiResponse.error("Username already taken"));
                }

                User user = User.builder()
                                .username(registerRequest.getUsername())
                                .password(passwordEncoder.encode(registerRequest.getPassword()))
                                .role(registerRequest.getRole())
                                .isAccountNonLocked(true)
                                .failedAttempts(0)
                                .build();

                userRepository.save(user);

                auditLoggerService.log("REGISTRATION_SUCCESS", user.getUsername(),
                                "Successfully registered user with role: " + user.getRole(), ip);
                Map<String, String> data = Map.of("username", user.getUsername(), "role", user.getRole().name());
                return ResponseEntity.ok(ApiResponse.success(data, "User registered successfully"));
        }

        @PostMapping("/login")
        public ResponseEntity<ApiResponse<?>> login(@Valid @RequestBody AuthRequest authRequest,
                        HttpServletRequest request) {
                String username = authRequest.getUsername();
                String ip = request.getRemoteAddr();

                Optional<User> userOpt = userRepository.findByUsername(username);

                if (userOpt.isEmpty()) {
                        auditLoggerService.log("LOGIN_FAILURE", username, "User not found for login attempt", ip);
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                        .body(ApiResponse.error("Invalid username or password"));
                }

                User user = userOpt.get();

                if (!user.isAccountNonLocked()) {

                        auditLoggerService.log("LOGIN_FAILURE_LOCKED", username, "Attempted login on locked account",
                                        ip);
                        return ResponseEntity.status(HttpStatus.LOCKED).body(ApiResponse
                                        .error("Account is locked. Please contact administrator to unlock."));
                }

                try {

                        authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(username, authRequest.getPassword()));

                        // Reset failed attempts upon successful login
                        if (user.getFailedAttempts() > 0) {
                                user.setFailedAttempts(0);
                                userRepository.save(user);
                        }

                        // Generate JWT and refresh token
                        String token = jwtUtils.generateToken(user);
                        String refreshToken = jwtUtils.generateRefreshToken(new HashMap<>(), user);

                        auditLoggerService.log("LOGIN_SUCCESS", username, "User successfully logged in", ip);
                        auditLoggerService.log("TOKEN_GENERATED", username, "JWT generated successfully for user", ip);

                        Map<String, String> data = Map.of("token", token, "refreshToken", refreshToken, "username",
                                        user.getUsername(), "role", user.getRole().name());

                        return ResponseEntity.ok(ApiResponse.success(data, "Login successful"));

                } catch (BadCredentialsException e) {

                        
                        int attempts = user.getFailedAttempts() + 1;
                        user.setFailedAttempts(attempts);

                        auditLoggerService.log("LOGIN_FAILURE_CREDENTIALS", username,"Invalid password attempt. Failed attempts count: " + attempts, ip);

                        if (attempts >= 5) {
                                user.setAccountNonLocked(false);
                                auditLoggerService.log("ACCOUNT_LOCKED", username, "Account locked due to 5 consecutive failed login attempts", ip);
                                userRepository.save(user);
                               
                                return ResponseEntity.status(HttpStatus.LOCKED)
                                                .body(ApiResponse.error(Map.of("failedAttempts", attempts),
                                                                "Account locked due to 5 consecutive failed login attempts"));
                        }

                        userRepository.save(user);
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                                        .body(ApiResponse.error(Map.of("failedAttempts", attempts),
                                                        "Invalid username or password"));
                } catch (LockedException e) {
                        auditLoggerService.log("LOGIN_FAILURE_LOCKED", username, "Attempted login on locked account", ip);
                        
                        return ResponseEntity.status(HttpStatus.LOCKED)
                                        .body(ApiResponse.error(
                                                        "Account is locked. Please contact administrator to unlock."));
                }
        }
}