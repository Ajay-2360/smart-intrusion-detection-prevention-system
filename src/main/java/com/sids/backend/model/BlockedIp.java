package com.sids.backend.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "blocked_ips")
public class BlockedIp {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String ipAddress;

    private String reason;
    private LocalDateTime blockedAt = LocalDateTime.now();
    private boolean active = true;

    public BlockedIp() {}

    public BlockedIp(String ipAddress, String reason) {
        this.ipAddress = ipAddress;
        this.reason = reason;
        this.blockedAt = LocalDateTime.now();
        this.active = true;
    }

    public Long getId() { return id; }
    public String getIpAddress() { return ipAddress; }
    public String getReason() { return reason; }
    public LocalDateTime getBlockedAt() { return blockedAt; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
}