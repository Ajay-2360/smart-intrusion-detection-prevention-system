package com.sids.backend.repository;

import com.sids.backend.model.AttackAlert;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.util.List;

@Repository
public interface AttackAlertRepository extends JpaRepository<AttackAlert, Long> {
    List<AttackAlert> findAllByOrderByDetectedAtDesc();
    List<AttackAlert> findByDetectedByEmailOrderByDetectedAtDesc(String email);
}