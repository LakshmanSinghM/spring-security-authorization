package com.example.jwtdemo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class JwtdemoApplication {


	//  We should seprate the logging stuff with the Spring AOP it mess the code readability

	public static void main(String[] args) {
		SpringApplication.run(JwtdemoApplication.class, args);
	}

}