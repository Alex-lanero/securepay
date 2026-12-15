package com.securepay.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.atlassian.oai.validator.OpenApiInteractionValidator;
import com.atlassian.oai.validator.model.Request;
import com.atlassian.oai.validator.model.SimpleResponse;
import com.atlassian.oai.validator.report.SimpleValidationReportFormat;
import com.atlassian.oai.validator.report.ValidationReport;
import com.securepay.auth.AuthTestClient.Response;
import java.nio.file.Path;

/** Checks a real response against api/openapi.yaml: status declared for the operation, content type and body schema. */
final class ContractValidator {

    private static final OpenApiInteractionValidator VALIDATOR = OpenApiInteractionValidator
            .createForSpecificationUrl(Path.of("api/openapi.yaml").toAbsolutePath().toUri().toString())
            .build();

    private ContractValidator() {
    }

    static void assertMatchesContract(Response response) {
        SimpleResponse.Builder actual = SimpleResponse.Builder.status(response.status());
        response.headers().firstValue("Content-Type").ifPresent(actual::withContentType);
        if (!response.raw().isEmpty()) {
            actual.withBody(response.raw());
        }
        ValidationReport report = VALIDATOR.validateResponse(response.path(), Request.Method.POST, actual.build());
        assertThat(report.hasErrors())
                .as("POST %s -> %d does not match the contract:%n%s%nbody: %s", response.path(), response.status(),
                        SimpleValidationReportFormat.getInstance().apply(report), response.raw())
                .isFalse();
    }
}
