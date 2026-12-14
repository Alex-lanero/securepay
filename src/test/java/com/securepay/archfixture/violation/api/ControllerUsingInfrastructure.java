package com.securepay.archfixture.violation.api;

import com.securepay.archfixture.violation.infrastructure.SomeAdapter;

/** Deliberate violation used by ArchitectureRulesSelfTest. Not production code. */
public class ControllerUsingInfrastructure {

    private SomeAdapter adapter;
}
