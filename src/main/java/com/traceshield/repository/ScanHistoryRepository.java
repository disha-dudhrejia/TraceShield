
package com.traceshield.repository;

import java.util.Optional;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import com.traceshield.model.ScanHistory;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface ScanHistoryRepository
        extends JpaRepository<ScanHistory, Long> {

    // Admin: All users ke scans
    List<ScanHistory> findAllByOrderByScannedAtDesc();

    // User: Sirf apne scans
    List<ScanHistory> findByUser_UsernameOrderByScannedAtDesc(
            String username
    );

    @Query("SELECT s FROM ScanHistory s LEFT JOIN FETCH s.user WHERE s.id = :id")
        Optional<ScanHistory> findByIdWithUser(@Param("id") Long id);

    long countByPdfDownloadedTrue();

    long countByRiskLevel(String riskLevel);

    // Preserve scan history when an account is deleted
@org.springframework.data.jpa.repository.Modifying
@org.springframework.data.jpa.repository.Query(
    "UPDATE ScanHistory s SET s.user = null WHERE s.user.id = :userId"
)
void unlinkScansByUserId(
    @org.springframework.data.repository.query.Param("userId") Long userId
);
}
