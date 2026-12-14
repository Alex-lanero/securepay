package com.securepay.shared.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class SecurityConfigTest {

    private final HttpClient client = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Test
    void shouldReturnGenericProblem401_whenCallingAnyEndpointWithoutCredentials() throws Exception {
        HttpResponse<String> response = get("/api/v1/accounts");

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(
                contentType -> assertThat(contentType).startsWith("application/problem+json"));
        assertThat(response.body()).isEqualTo(ProblemAuthenticationEntryPoint.BODY);
    }

    @Test
    void shouldNotRevealWhetherEndpointExists_whenCallingUnknownPathWithoutCredentials() throws Exception {
        HttpResponse<String> existingLooking = get("/api/v1/accounts");
        HttpResponse<String> nonsense = get("/does-not-exist/at-all");

        assertThat(nonsense.statusCode()).isEqualTo(existingLooking.statusCode());
        assertThat(nonsense.body()).isEqualTo(existingLooking.body());
    }

    @Test
    void shouldDenyAccess_whenSendingAnInvalidBearerToken() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri("/api/v1/accounts"))
                .header("Authorization", "Bearer not-a-real-token")
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(401);
    }

    private HttpResponse<String> get(String path) throws Exception {
        return client.send(HttpRequest.newBuilder(uri(path)).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
