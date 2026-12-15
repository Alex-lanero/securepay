package com.securepay.auth.infrastructure.audit;

import java.util.List;
import java.util.UUID;
import org.springframework.data.repository.Repository;

/**
 * Deliberately not a JpaRepository: only insert and read are exposed, there is no update or delete to call by mistake.
 */
interface SpringDataAuditEvents extends Repository<AuditEventEntity, Long> {

    AuditEventEntity save(AuditEventEntity event);

    List<AuditEventEntity> findByCustomerIdOrderByIdAsc(UUID customerId);
}
