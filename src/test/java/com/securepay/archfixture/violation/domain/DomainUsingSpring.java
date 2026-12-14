package com.securepay.archfixture.violation.domain;

import org.springframework.util.Assert;

/**
 * Deliberate violation used by ArchitectureRulesSelfTest. Not production code.
 * Uses a Spring utility rather than a stereotype annotation so component scanning does not pick it up.
 */
public class DomainUsingSpring {

    public DomainUsingSpring(String value) {
        Assert.hasText(value, "value");
    }
}
