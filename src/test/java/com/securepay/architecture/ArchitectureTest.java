package com.securepay.architecture;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class ArchitectureTest {

    private static JavaClasses productionClasses;

    @BeforeAll
    static void importProductionClasses() {
        productionClasses = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages("com.securepay");
    }

    @Test
    void shouldKeepDomainIndependent_whenAnalysingProductionCode() {
        ArchitectureRules.DOMAIN_DOES_NOT_DEPEND_ON_OTHER_LAYERS.check(productionClasses);
    }

    @Test
    void shouldKeepDomainFrameworkFree_whenAnalysingProductionCode() {
        ArchitectureRules.DOMAIN_IS_FRAMEWORK_FREE.check(productionClasses);
    }

    @Test
    void shouldKeepApiAwayFromInfrastructure_whenAnalysingProductionCode() {
        ArchitectureRules.API_DOES_NOT_ACCESS_INFRASTRUCTURE.check(productionClasses);
    }

    @Test
    void shouldKeepApplicationAwayFromAdapters_whenAnalysingProductionCode() {
        ArchitectureRules.APPLICATION_DOES_NOT_DEPEND_ON_ADAPTERS.check(productionClasses);
    }
}
