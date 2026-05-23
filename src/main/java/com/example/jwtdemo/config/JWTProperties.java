package com.example.jwtdemo.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "jwt")
@Validated
public class JWTProperties {

    @NotBlank(message = "JWT secret must not be blank")
    private String secret;

    @NotNull(message = "JWT access token expiration must not be null")
    private Long accessTokenExpiration;

    @NotNull(message = "JWT refresh token expiration must not be null")
    private Long refreshTokenExpiration;

    @NotBlank(message = "JWT issuer must not be blank")
    private String issuer;
}