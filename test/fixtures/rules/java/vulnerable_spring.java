package com.example.fixtures;

import java.util.List;
import java.util.Map;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.apache.velocity.app.Velocity;
import org.apache.velocity.VelocityContext;

@RestController
@RequestMapping("/api")
public class VulnerableController {
    private final JdbcTemplate jdbcTemplate;
    private final RestTemplate restTemplate = new RestTemplate();

    // ruleid: relacel.java.hardcoded-credentials.assigned-secret
    private String clientSecret = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";

    VulnerableController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> users(@RequestParam("sort") String sort) {
        // ruleid: relacel.java.sql-injection.built-query
        return jdbcTemplate.queryForList(String.format("SELECT id, email FROM users ORDER BY %s", sort));
    }

    @GetMapping("/greet")
    public String greet(@RequestParam String name) {
        // ruleid: relacel.java.xss.spring-string-response
        return "<p>Hello " + name + "</p>";
    }

    @GetMapping("/preview")
    public Map<String, Integer> preview(@RequestParam("url") String url) {
        // ruleid: relacel.java.ssrf.request-url
        return Map.of("bytes", restTemplate.getForObject(url, String.class).length());
    }

    @PostMapping("/calc")
    public Object calc(@RequestBody Map<String, String> body) {
        ExpressionParser parser = new SpelExpressionParser();
        // ruleid: relacel.java.code-injection.expression-language
        return parser.parseExpression(body.get("expression")).getValue();
    }

    @PostMapping("/render")
    public Map<String, Object> render(@RequestParam("template") String template) {
        java.io.StringWriter out = new java.io.StringWriter();
        // ruleid: relacel.java.template-injection.request-template
        Velocity.evaluate(new VelocityContext(), out, "preview", template);
        return Map.of("length", out.toString().length());
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestParam("user") String user) {
        // ruleid: relacel.java.insecure-cookie.flags-missing
        ResponseCookie cookie = ResponseCookie.from("auth_token", user).path("/").httpOnly(true).build();
        return Map.of("cookie", cookie.toString());
    }

    public void addCorsMappings(CorsRegistry registry) {
        // ruleid: relacel.java.cors-misconfiguration.any-origin-credentials
        registry.addMapping("/**").allowedOriginPatterns("*").allowedMethods("*").allowCredentials(true);
    }
}
