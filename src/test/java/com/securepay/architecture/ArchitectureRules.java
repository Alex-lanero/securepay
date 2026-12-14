package com.securepay.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.lang.ArchRule;

/**
 * Hexagonal rules from CLAUDE.md §3, written once and applied both to production code
 * ({@link ArchitectureTest}) and to deliberately broken fixtures ({@link ArchitectureRulesSelfTest}).
 * Rules are package-pattern based, so they apply to every module ({@code com.securepay.<module>.<layer>}).
 * {@code allowEmptyShould(true)}: modules are added spec by spec; an empty layer must not fail the build.
 */
final class ArchitectureRules {

    private ArchitectureRules() {
    }

    /** CLAUDE.md §3: domain does not depend on any other layer. */
    static final ArchRule DOMAIN_DOES_NOT_DEPEND_ON_OTHER_LAYERS = noClasses()
            .that().resideInAPackage("..domain..")
            .should().dependOnClassesThat().resideInAnyPackage("..application..", "..infrastructure..", "..api..")
            .allowEmptyShould(true)
            .because("CLAUDE.md §3: domain has no dependencies on other layers");

    /** CLAUDE.md §3: domain has no Spring/JPA dependencies; §6: no Lombok in domain. */
    static final ArchRule DOMAIN_IS_FRAMEWORK_FREE = noClasses()
            .that().resideInAPackage("..domain..")
            .should().dependOnClassesThat().resideInAnyPackage(
                    "org.springframework..", "jakarta.persistence..", "org.hibernate..", "lombok..")
            .allowEmptyShould(true)
            .because("CLAUDE.md §3 and §6: domain is plain Java (no Spring, JPA or Lombok)");

    /** CLAUDE.md §3: api does not access infrastructure. */
    static final ArchRule API_DOES_NOT_ACCESS_INFRASTRUCTURE = noClasses()
            .that().resideInAPackage("..api..")
            .should().dependOnClassesThat().resideInAPackage("..infrastructure..")
            .allowEmptyShould(true)
            .because("CLAUDE.md §3: api does not access infrastructure");

    /**
     * Hexagonal architecture: use cases depend on ports, never on adapters.
     * Not listed explicitly in CLAUDE.md §3; proposed in this PR (see docs/ai-workflow.md).
     */
    static final ArchRule APPLICATION_DOES_NOT_DEPEND_ON_ADAPTERS = noClasses()
            .that().resideInAPackage("..application..")
            .should().dependOnClassesThat().resideInAnyPackage("..infrastructure..", "..api..")
            .allowEmptyShould(true)
            .because("hexagonal architecture: application depends on ports, not on adapters");
}
