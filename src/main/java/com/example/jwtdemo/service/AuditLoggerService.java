package com.example.jwtdemo.service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import org.springframework.stereotype.Service;
import com.example.jwtdemo.model.AuditLog;
import com.example.jwtdemo.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuditLoggerService {

    private final AuditLogRepository auditLogRepository;

    public void log(String eventType, String username, String message, String ipAddress) {
        LocalDateTime now = LocalDateTime.now();

        // Write to Database
        try {
            AuditLog auditLog = AuditLog.builder()
                    .eventType(eventType)
                    .username(username)
                    .message(message)
                    .timestamp(now)
                    .ipAddress(ipAddress)
                    .build();
            auditLogRepository.save(auditLog);
            log.info("Successfully saved audit log to DB: {} for user: {}", eventType, username);
        } catch (Exception e) {
            log.error("Failed to save audit log to Database", e);
        }

        String formattedTime = now.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        String logLine = String.format("[%s] [AUDIT] [%s] User: %s - IP: %s - Message: %s",
                formattedTime, eventType, username, ipAddress, message);

        // Print to standard slf4j logger as well
        log.info(logLine);
    }
}