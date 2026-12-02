
package com.traceshield.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "scan_history")
public class ScanHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 2048)
    private String website;

    private int securityScore;

    private String riskLevel;

    private LocalDateTime scannedAt;

    @Lob
    @Column(columnDefinition = "LONGTEXT")
    private String resultsJson;

    @Column(nullable = false)
    private boolean pdfDownloaded = false;

    // User who performed this scan
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = true)
    private User user;

    public ScanHistory() {
    }

    public Long getId() {
        return id;
    }

    public String getWebsite() {
        return website;
    }

    public void setWebsite(String website) {
        this.website = website;
    }

    public int getSecurityScore() {
        return securityScore;
    }

    // Calculate website security grade from score
@Transient
public String getSecurityGrade() {

    if (securityScore >= 90) {
        return "A";
    } else if (securityScore >= 80) {
        return "B";
    } else if (securityScore >= 70) {
        return "C";
    } else if (securityScore >= 50) {
        return "D";
    } else {
        return "F";
    }
}

    public void setSecurityScore(int securityScore) {
        this.securityScore = securityScore;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }

    public void setScannedAt(LocalDateTime scannedAt) {
        this.scannedAt = scannedAt;
    }

    public String getResultsJson() {
        return resultsJson;
    }

    public void setResultsJson(String resultsJson) {
        this.resultsJson = resultsJson;
    }

    public boolean isPdfDownloaded() {
        return pdfDownloaded;
    }

    public void setPdfDownloaded(boolean pdfDownloaded) {
        this.pdfDownloaded = pdfDownloaded;
    }

    public User getUser() {
        return user;
    }

    public void setUser(User user) {
        this.user = user;
    }
}
