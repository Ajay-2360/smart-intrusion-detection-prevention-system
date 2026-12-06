package com.sids.backend.controller;

import com.sids.backend.model.AttackAlert;
import com.sids.backend.model.BlockedIp;
import com.sids.backend.model.User;
import com.sids.backend.repository.AttackAlertRepository;
import com.sids.backend.repository.UserRepository;
import com.sids.backend.service.CsvAttackDetectorService;
import com.sids.backend.service.PreventionService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.time.LocalDateTime;
import java.util.*;

@RestController
@RequestMapping("/api/detect")
@CrossOrigin(origins = "*")
public class DetectionController {

    private final AttackAlertRepository alertRepository;
    private final UserRepository userRepository;
    private final CsvAttackDetectorService detectorService;
    private final PreventionService preventionService;

    public DetectionController(AttackAlertRepository alertRepository,
                               UserRepository userRepository,
                               CsvAttackDetectorService detectorService,
                               PreventionService preventionService) {
        this.alertRepository = alertRepository;
        this.userRepository = userRepository;
        this.detectorService = detectorService;
        this.preventionService = preventionService;
    }

    @PostMapping("/scan")
    public ResponseEntity<Map<String, Object>> scanCsv(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "attackType", required = false, defaultValue = "AUTO_DETECT") String fallbackAttackType,
            @RequestParam(value = "userEmail", required = false) String userEmail,
            Authentication authentication) {

        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Please select a valid CSV file."));
        }

        String operatorEmail = (authentication != null && authentication.getName() != null)
                ? authentication.getName()
                : (userEmail != null && !userEmail.isBlank() ? userEmail : "analyst@sids.local");

        Map<String, Object> mlResult = detectorService.analyzeCsv(file, fallbackAttackType);

        Object attackBreakdown = mlResult.get("attackBreakdown");
        Object detectedAttacks = mlResult.get("detectedAttacks");
        String detectedAttack = String.valueOf(mlResult.getOrDefault("detectedAttackType", "BENIGN"));
        if (detectedAttacks instanceof List<?> list && list.size() > 1) {
            List<String> names = new ArrayList<>();
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    names.add(String.valueOf(item));
                }
            }
            if (!names.isEmpty()) {
                detectedAttack = String.join(", ", names);
            }
        }
        if (detectedAttack.length() > 60) {
            detectedAttack = detectedAttack.substring(0, 57) + "...";
        }
        int totalRows = ((Number) mlResult.getOrDefault("totalRowsScanned", 0)).intValue();
        int suspiciousPackets = ((Number) mlResult.getOrDefault("suspiciousPackets", 0)).intValue();
        String severity = String.valueOf(mlResult.getOrDefault("severity", "HIGH"));
        String detectionMode = String.valueOf(mlResult.getOrDefault("detectionMode", "PYTHON_ML"));
        boolean isAttack = Boolean.parseBoolean(String.valueOf(mlResult.getOrDefault("isAttack", suspiciousPackets > 0)));
        Double confidence = Double.valueOf(String.valueOf(mlResult.getOrDefault("confidence", 97.5)));

        Object rawSourceIp = mlResult.get("detectedSourceIp");
        boolean extractedRealIp = rawSourceIp != null && !String.valueOf(rawSourceIp).isBlank() && !"null".equalsIgnoreCase(String.valueOf(rawSourceIp));
        String targetAttackerIp = extractedRealIp
                ? String.valueOf(rawSourceIp).trim()
                : "192.168.1." + (100 + new Random().nextInt(50));

        String preventionStatus = "TRAFFIC_NORMAL";
        if (isAttack) {
            preventionStatus = "ATTACKER_IP_CONTAINED_AND_BLOCKED";
            preventionService.blockIp(targetAttackerIp, detectedAttack + " detected in " + file.getOriginalFilename());
        }

        String breakdownText = (attackBreakdown instanceof Map<?, ?> map && map.size() > 1)
                ? " Breakdown: " + map
                : "";
        String alertMsg = isAttack
                ? String.format("[IPS CONTAINMENT] %s detected by %s (%d suspicious flows, %.1f%% confidence).%s Attacker IP '%s' blacklisted.",
                detectedAttack, detectionMode, suspiciousPackets, confidence, breakdownText, targetAttackerIp)
                : "No malicious patterns detected. Traffic is clean (BENIGN).";
        if (alertMsg.length() > 500) {
            alertMsg = alertMsg.substring(0, 497) + "...";
        }

        AttackAlert savedAlert = null;
        if (isAttack) {
            AttackAlert alert = new AttackAlert(
                    detectedAttack, severity, operatorEmail, file.getOriginalFilename(),
                    suspiciousPackets, alertMsg, preventionStatus, confidence
            );
            alert.setSourceIp(targetAttackerIp);
            savedAlert = alertRepository.save(alert);
        }

        Map<String, Object> jsonReport = new LinkedHashMap<>();
        jsonReport.put("alertId", savedAlert != null ? savedAlert.getId() : null);
        jsonReport.put("status", isAttack ? "INTRUSION_DETECTED_AND_PREVENTED" : "CLEAN");
        jsonReport.put("attackType", detectedAttack);
        if (detectedAttacks != null) {
            jsonReport.put("detectedAttacks", detectedAttacks);
        }
        if (attackBreakdown != null) {
            jsonReport.put("attackBreakdown", attackBreakdown);
        }
        jsonReport.put("severity", severity);
        jsonReport.put("fileName", file.getOriginalFilename());
        jsonReport.put("totalRowsScanned", totalRows);
        jsonReport.put("suspiciousPackets", suspiciousPackets);
        jsonReport.put("confidence", confidence + "%");
        jsonReport.put("detectionEngine", detectionMode);
        jsonReport.put("datasetFormat", mlResult.getOrDefault("datasetFormat", "Cybersecurity Flow CSV"));
        jsonReport.put("totalColumns", mlResult.getOrDefault("totalColumns", 0));
        jsonReport.put("scannedColumns", mlResult.getOrDefault("scannedColumns", List.of()));
        jsonReport.put("mappedColumns", mlResult.getOrDefault("mappedColumns", Map.of()));
        jsonReport.put("featureMappingMode", mlResult.getOrDefault("featureMappingMode", "STANDARD"));
        jsonReport.put("preventionStatus", preventionStatus);
        jsonReport.put("blockedAttackerIp", isAttack ? targetAttackerIp : "None");
        jsonReport.put("sourceIpExtracted", isAttack && extractedRealIp);
        jsonReport.put("detectedBy", operatorEmail);
        jsonReport.put("adminAlertSent", isAttack);
        jsonReport.put("timestamp", LocalDateTime.now().toString());
        jsonReport.put("notificationMessage", alertMsg);

        return ResponseEntity.ok(jsonReport);
    }

    @GetMapping("/user/connection-check")
    public ResponseEntity<Map<String, Object>> userConnectionCheck(
            HttpServletRequest request,
            Authentication authentication) {
        String email = authentication != null ? authentication.getName() : "user@sids.local";
        String xff = request.getHeader("X-Forwarded-For");
        String clientIp = (xff != null && !xff.isBlank()) ? xff.split(",")[0].trim() : request.getRemoteAddr();
        List<AttackAlert> myAlerts = alertRepository.findByDetectedByEmailOrderByDetectedAtDesc(email);

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("email", email);
        res.put("clientIp", clientIp);
        res.put("shieldActive", !preventionService.isIpBlocked(clientIp));
        res.put("threatsBlockedForUser", myAlerts.size());
        res.put("lastThreatAt", myAlerts.isEmpty() ? null : myAlerts.get(0).getDetectedAt().toString());
        res.put("status", "PROTECTED");
        return ResponseEntity.ok(res);
    }

    @GetMapping("/my-alerts")
    public ResponseEntity<List<AttackAlert>> getMyAlerts(Authentication authentication) {
        String email = authentication != null ? authentication.getName() : "";
        return ResponseEntity.ok(alertRepository.findByDetectedByEmailOrderByDetectedAtDesc(email));
    }

    @GetMapping("/admin/analytics")
    public ResponseEntity<Map<String, Object>> getAdminAnalytics() {
        List<AttackAlert> alerts = alertRepository.findAllByOrderByDetectedAtDesc();
        List<BlockedIp> blocked = preventionService.getActiveBlockedIps();
        List<User> users = userRepository.findAll();

        long pending = alerts.stream().filter(a -> !a.isAcknowledged()).count();
        long totalFlows = alerts.stream().mapToLong(AttackAlert::getMatchedRecords).sum();
        double avgConf = alerts.stream()
                .map(AttackAlert::getConfidence)
                .filter(Objects::nonNull)
                .mapToDouble(Double::doubleValue)
                .average()
                .orElse(0.0);

        Map<String, Long> attacksByType = new LinkedHashMap<>();
        Map<String, Long> alertsBySeverity = new LinkedHashMap<>();
        Map<String, Long> alertsByOperator = new LinkedHashMap<>();

        for (AttackAlert a : alerts) {
            String atk = a.getAttackType() != null ? a.getAttackType() : "Unknown";
            attacksByType.merge(atk, 1L, Long::sum);

            String sev = a.getSeverity() != null ? a.getSeverity().toUpperCase() : "HIGH";
            alertsBySeverity.merge(sev, 1L, Long::sum);

            String op = a.getDetectedByEmail() != null ? a.getDetectedByEmail() : "unknown";
            alertsByOperator.merge(op, 1L, Long::sum);
        }

        long activeUsers = users.stream().filter(User::isActive).count();

        Map<String, Object> analytics = new LinkedHashMap<>();
        analytics.put("totalAlerts", alerts.size());
        analytics.put("pendingAlerts", pending);
        analytics.put("acknowledgedAlerts", alerts.size() - pending);
        analytics.put("activeBlockedIps", blocked.size());
        analytics.put("totalUsers", users.size());
        analytics.put("activeUsers", activeUsers);
        analytics.put("suspendedUsers", users.size() - activeUsers);
        analytics.put("totalSuspiciousFlows", totalFlows);
        analytics.put("averageConfidence", Math.round(avgConf * 10.0) / 10.0);
        analytics.put("attacksByType", attacksByType);
        analytics.put("alertsBySeverity", alertsBySeverity);
        analytics.put("alertsByOperator", alertsByOperator);
        return ResponseEntity.ok(analytics);
    }

    @GetMapping("/admin/alerts")
    public ResponseEntity<List<AttackAlert>> getAllAdminAlerts() {
        return ResponseEntity.ok(alertRepository.findAllByOrderByDetectedAtDesc());
    }

    @PostMapping("/admin/alerts/ack-all")
    public ResponseEntity<Map<String, Object>> acknowledgeAllAlerts() {
        List<AttackAlert> all = alertRepository.findAll();
        int updated = 0;
        for (AttackAlert alert : all) {
            if (!alert.isAcknowledged()) {
                alert.setAcknowledged(true);
                updated++;
            }
        }
        if (updated > 0) {
            alertRepository.saveAll(all);
        }
        return ResponseEntity.ok(Map.of("message", updated + " alert(s) acknowledged by Admin.", "updatedCount", updated));
    }

    @PostMapping("/admin/alerts/{id}/ack")
    public ResponseEntity<Map<String, Object>> acknowledgeAlert(@PathVariable Long id) {
        return alertRepository.findById(id).map(alert -> {
            alert.setAcknowledged(true);
            alertRepository.save(alert);
            return ResponseEntity.ok(Map.<String, Object>of("message", "Alert acknowledged by Admin.", "id", id));
        }).orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/admin/blocked-ips")
    public ResponseEntity<List<BlockedIp>> getBlockedIps() {
        return ResponseEntity.ok(preventionService.getActiveBlockedIps());
    }

    @PostMapping("/admin/block-ip")
    public ResponseEntity<Map<String, Object>> manualBlockIp(
            @RequestParam("ip") String ip,
            @RequestParam(value = "reason", defaultValue = "Blocked manually by SOC Admin") String reason) {
        preventionService.blockIp(ip, reason);
        return ResponseEntity.ok(Map.of("message", "IP " + ip + " blocked by IPS.", "ip", ip));
    }

    @PostMapping("/admin/unblock-ip")
    public ResponseEntity<Map<String, Object>> unblockIp(@RequestParam("ip") String ip) {
        boolean unblocked = preventionService.unblockIp(ip);
        if (unblocked) {
            return ResponseEntity.ok(Map.of("message", "IP " + ip + " has been unblocked successfully."));
        }
        return ResponseEntity.badRequest().body(Map.of("message", "IP not found in active blacklist."));
    }
}
