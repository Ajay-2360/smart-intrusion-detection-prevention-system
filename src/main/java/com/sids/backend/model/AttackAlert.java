package com.sids.backend.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "alerts")
public class AttackAlert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 120)
    private String attackType;

    @Column(length = 64)
    private String sourceIp;

    @Column(nullable = false, length = 20)
    private String severity;

    @Column(nullable = false, length = 120)
    private String detectedByEmail;

    @Column(nullable = false, length = 150)
    private String fileName;

    private int matchedRecords;

    @Column(length = 500)
    private String message;

    @Column(length = 60)
    private String preventionStatus; // e.g., "IP_BLOCKED", "CONTAINED"

    private Double confidence;

    @Column(nullable = false)
    private boolean adminNotified = true;

    @Column(nullable = false)
    private boolean acknowledged = false;

    private LocalDateTime detectedAt = LocalDateTime.now();

    public AttackAlert() {}

    public AttackAlert(String attackType, String severity, String detectedByEmail,
                       String fileName, int matchedRecords, String message, 
                       String preventionStatus, Double confidence) {
        this.attackType = attackType;
        this.severity = severity;
        this.detectedByEmail = detectedByEmail;
        this.fileName = fileName;
        this.matchedRecords = matchedRecords;
        this.message = message;
        this.preventionStatus = preventionStatus;
        this.confidence = confidence;
        this.adminNotified = true;
        this.acknowledged = false;
        this.detectedAt = LocalDateTime.now();
    }

    public Long getId() { return id; }
    public String getAttackType() { return attackType; }
    public String getSeverity() { return severity; }
    public String getDetectedByEmail() { return detectedByEmail; }
    public String getFileName() { return fileName; }
    public int getMatchedRecords() { return matchedRecords; }
    public String getMessage() { return message; }
    public String getPreventionStatus() { return preventionStatus; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public Double getConfidence() { return confidence; }
    public boolean isAdminNotified() { return adminNotified; }
    public boolean isAcknowledged() { return acknowledged; }
    public void setAcknowledged(boolean acknowledged) { this.acknowledged = acknowledged; }
    public LocalDateTime getDetectedAt() { return detectedAt; }
}