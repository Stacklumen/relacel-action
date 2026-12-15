package com.example.fixtures;

import java.util.List;
import java.util.Map;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.util.HtmlUtils;

@RestController
@RequestMapping("/api")
public class SafeController {
    private static final Map<String, String> SORT_COLUMNS = Map.of("email", "email", "created", "created_at");

    private final JdbcTemplate jdbcTemplate;
    private final UserService userService;
    private final RestTemplate restTemplate = new RestTemplate();

    private String clientSecret = System.getenv("CLIENT_SECRET");

    SafeController(JdbcTemplate jdbcTemplate, UserService userService) {
        this.jdbcTemplate = jdbcTemplate;
        this.userService = userService;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> users(@RequestParam("name") String name) {
        return jdbcTemplate.queryForList("SELECT id, email FROM users WHERE name = ?", name);
    }

    @GetMapping("/greet")
    public String greet(@RequestParam String name) {
        return "<p>Hello " + HtmlUtils.htmlEscape(name) + "</p>";
    }

    @GetMapping(value = "/echo", produces = "text/plain")
    public String echo(@RequestParam String text) {
        return "You sent " + text;
    }

    @GetMapping("/users/{id}/email")
    public String email(@PathVariable("id") long id) {
        return userService.findById(id).getEmail();
    }

    @GetMapping("/preview")
    public Map<String, Integer> preview(@RequestParam("id") String id) {
        return Map.of("bytes", restTemplate.getForObject("https://api.example.com/items/{id}", String.class, id).length());
    }

    @PostMapping("/calc")
    public Object calc(@RequestBody Map<String, Integer> body) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression("#a + #b").getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestParam("user") String user) {
        ResponseCookie cookie = ResponseCookie.from("auth_token", user).path("/").httpOnly(true).secure(true).sameSite("Lax").build();
        return Map.of("cookie", cookie.toString());
    }

    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/**").allowedOrigins("https://app.example.com").allowedMethods("GET", "POST").allowCredentials(true);
    }

    interface UserService {
        User findById(long id);
    }

    interface User {
        String getEmail();
    }
}
