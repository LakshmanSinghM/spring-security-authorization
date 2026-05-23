package com.example.jwtdemo.config;

import java.io.IOException;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import com.example.jwtdemo.service.AuditLoggerService;
import com.example.jwtdemo.service.OurUserDetailedService;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JWTUtils jwtUtils;
    private final OurUserDetailedService ourUserDetailedService;
    private final AuditLoggerService auditLoggerService;

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

        final String authHeader = request.getHeader("Authorization");
        final String jwt;
        final String username;

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        jwt = authHeader.substring(7);

        try {

            username = jwtUtils.extractUsername(jwt);

            if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                UserDetails userDetails = this.ourUserDetailedService.loadUserByUsername(username);

                if (jwtUtils.isTokenValid(jwt, userDetails)) {
                    // Create a new security context

                    UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(userDetails,
                            null, userDetails.getAuthorities());

                    authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                    SecurityContextHolder.getContext().setAuthentication(authToken);
                } else {
                    auditLoggerService.log("INVALID_TOKEN", username, "Provided JWT token is invalid",
                            request.getRemoteAddr());
                }
            }
        } catch (ExpiredJwtException e) {
            String expiredUser = e.getClaims().getSubject();
            
            auditLoggerService.log("EXPIRED_TOKEN", expiredUser != null ? expiredUser : "unknown", "JWT token is expired: " + e.getMessage(), request.getRemoteAddr());
            handleAuthenticationException(response, "JWT token has expired. Please authenticate again.",HttpServletResponse.SC_UNAUTHORIZED);
           
            return;
        } catch (JwtException e) {
           
            auditLoggerService.log("MALFORMED_TOKEN", "unknown","Malformed JWT token error: " + e.getMessage(), request.getRemoteAddr());
            handleAuthenticationException(response, "Invalid JWT token. Access Denied.", HttpServletResponse.SC_UNAUTHORIZED);
           
            return;
        } catch (Exception e) {
            
            auditLoggerService.log("TOKEN_AUTH_ERROR", "unknown","Token authentication processing failed: " + e.getMessage(), request.getRemoteAddr());
            handleAuthenticationException(response, "Authentication failure: " + e.getMessage(), HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }

        // pass request further through the filter chain
        filterChain.doFilter(request, response);
    }

    private void handleAuthenticationException(HttpServletResponse response, String message, int status)
            throws IOException {

        response.setStatus(status);
        response.setContentType("application/json");
        String jsonResponse = String.format("{\"error\": \"Unauthorized\", \"message\": \"%s\", \"status\": %d}",message, status);
       
        response.getWriter().write(jsonResponse);
    }
}