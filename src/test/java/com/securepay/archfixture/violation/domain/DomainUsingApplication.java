package com.securepay.archfixture.violation.domain;

import com.securepay.archfixture.violation.application.SomeUseCase;

/** Deliberate violation used by ArchitectureRulesSelfTest. Not production code. */
public class DomainUsingApplication {

    private SomeUseCase useCase;
}
