package com.securepay;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * CLAUDE.md §4: passwords must never be logged. Spring Boot's default UserDetailsService
 * prints a generated password at startup; this test fails if that auto-configuration comes back.
 * Starts its own context (not the cached test context) so the startup log is always captured.
 */
@ExtendWith(OutputCaptureExtension.class)
class StartupLogTest {

    @Test
    void shouldNotLogAnyGeneratedPassword_whenApplicationStarts(CapturedOutput output) {
        try (ConfigurableApplicationContext ignored = SpringApplication.run(
                SecurePayApplication.class, "--spring.profiles.active=test", "--server.port=0")) {

            assertThat(output.getAll())
                    .contains("Tomcat started on port") // proves the startup log was captured

                    .doesNotContainIgnoringCase("generated security password");
        }
    }
}
