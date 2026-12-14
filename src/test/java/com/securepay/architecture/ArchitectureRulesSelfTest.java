package com.securepay.architecture;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.securepay.archfixture.violation.api.ControllerUsingInfrastructure;
import com.securepay.archfixture.violation.application.UseCaseUsingAdapter;
import com.securepay.archfixture.violation.domain.DomainUsingApplication;
import com.securepay.archfixture.violation.domain.DomainUsingSpring;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.lang.ArchRule;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Guards against rules that pass vacuously (e.g. a typo in a package pattern plus {@code allowEmptyShould}).
 * Each rule is run against a fixture that breaks it on purpose and must fail, naming the offending class.
 */
class ArchitectureRulesSelfTest {

    private static JavaClasses fixtures;

    @BeforeAll
    static void importFixtures() {
        fixtures = new ClassFileImporter().importPackages("com.securepay.archfixture.violation");
    }

    @Test
    void shouldDetectViolation_whenDomainDependsOnApplication() {
        assertRuleFailsFor(ArchitectureRules.DOMAIN_DOES_NOT_DEPEND_ON_OTHER_LAYERS, DomainUsingApplication.class);
    }

    @Test
    void shouldDetectViolation_whenDomainDependsOnSpring() {
        assertRuleFailsFor(ArchitectureRules.DOMAIN_IS_FRAMEWORK_FREE, DomainUsingSpring.class);
    }

    @Test
    void shouldDetectViolation_whenApiDependsOnInfrastructure() {
        assertRuleFailsFor(ArchitectureRules.API_DOES_NOT_ACCESS_INFRASTRUCTURE, ControllerUsingInfrastructure.class);
    }

    @Test
    void shouldDetectViolation_whenApplicationDependsOnAdapter() {
        assertRuleFailsFor(ArchitectureRules.APPLICATION_DOES_NOT_DEPEND_ON_ADAPTERS, UseCaseUsingAdapter.class);
    }

    private static void assertRuleFailsFor(ArchRule rule, Class<?> offender) {
        assertThatThrownBy(() -> rule.check(fixtures))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining(offender.getName());
    }
}
