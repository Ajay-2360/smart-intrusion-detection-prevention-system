package com.sids.backend.service;

import com.sids.backend.model.BlockedIp;
import com.sids.backend.repository.BlockedIpRepository;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class PreventionService {

    private static final Logger log = LoggerFactory.getLogger(PreventionService.class);
    private final BlockedIpRepository blockedIpRepository;
    private final Set<String> activeBlacklist = ConcurrentHashMap.newKeySet();

    @Value("${sids.ips.os-firewall-enabled:false}")
    private boolean osFirewallEnabled;

    public PreventionService(BlockedIpRepository blockedIpRepository) {
        this.blockedIpRepository = blockedIpRepository;
    }

    @PostConstruct
    public void loadActiveBlacklist() {
        for (BlockedIp blocked : blockedIpRepository.findByActiveTrue()) {
            if (blocked.getIpAddress() != null && !blocked.getIpAddress().isBlank()) {
                activeBlacklist.add(blocked.getIpAddress().trim());
            }
        }
        log.info("[IPS] Loaded {} active blocked IP(s) from database.", activeBlacklist.size());
    }

    public boolean isIpBlocked(String ip) {
        return ip != null && activeBlacklist.contains(ip.trim());
    }

    public synchronized void blockIp(String ip, String reason) {
        if (ip == null || ip.isBlank()) return;
        String cleanIp = ip.trim();
        activeBlacklist.add(cleanIp);

        Optional<BlockedIp> existing = blockedIpRepository.findByIpAddress(cleanIp);
        if (existing.isPresent()) {
            BlockedIp b = existing.get();
            b.setActive(true);
            blockedIpRepository.save(b);
        } else {
            blockedIpRepository.save(new BlockedIp(cleanIp, reason));
        }

        if (osFirewallEnabled) {
            applyOsFirewallRule(cleanIp, true);
        }
        log.warn("[IPS ACTIVE] Attacker IP '{}' blocked and blacklisted. Reason: {}", cleanIp, reason);
    }

    public synchronized boolean unblockIp(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String cleanIp = ip.trim();
        activeBlacklist.remove(cleanIp);
        Optional<BlockedIp> existing = blockedIpRepository.findByIpAddress(cleanIp);
        if (existing.isPresent()) {
            BlockedIp b = existing.get();
            b.setActive(false);
            blockedIpRepository.save(b);
            if (osFirewallEnabled) {
                applyOsFirewallRule(cleanIp, false);
            }
            log.info("[IPS] IP '{}' unblocked by Administrator.", cleanIp);
            return true;
        }
        return false;
    }

    public List<BlockedIp> getActiveBlockedIps() {
        return blockedIpRepository.findByActiveTrue();
    }

    private void applyOsFirewallRule(String ip, boolean block) {
        if ("127.0.0.1".equals(ip) || "::1".equals(ip) || "0.0.0.0".equals(ip)) return;
        if (!ip.matches("^[0-9a-fA-F:.]+$")) return;
        String ruleName = "SIDS_GUARD_BLOCK_" + ip.replace(":", "_");
        try {
            String os = System.getProperty("os.name", "").toLowerCase();
            if (os.contains("win")) {
                List<String> cmd = block
                        ? List.of("netsh", "advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=in", "action=block", "remoteip=" + ip)
                        : List.of("netsh", "advfirewall", "firewall", "delete", "rule", "name=" + ruleName);
                new ProcessBuilder(cmd).start();
            }
        } catch (Exception e) {
            log.warn("[IPS OS FIREWALL] Could not apply OS rule for {}: {}", ip, e.getMessage());
        }
    }
}
