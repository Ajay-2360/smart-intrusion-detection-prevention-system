package com.sids.backend;

import com.sids.backend.model.User;
import com.sids.backend.repository.UserRepository;
import com.sids.backend.security.JwtService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SidsSecurityAndDetectionTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JwtService jwtService;

    @Test
    void registerHashesPasswordAndHidesItFromResponse() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Test User\",\"email\":\"tester@sids.local\",\"password\":\"secret123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token", not(emptyString())))
                .andExpect(jsonPath("$.user.email").value("tester@sids.local"))
                .andExpect(jsonPath("$.user.role").value("ANALYST"))
                .andExpect(jsonPath("$.user.password").doesNotExist());

        User saved = userRepository.findByEmail("tester@sids.local").orElseThrow();
        assertTrue(saved.getPassword().startsWith("$2"));
        assertNotEquals("secret123", saved.getPassword());
    }

    @Test
    void adminEndpointsRequireAdminRole() throws Exception {
        mockMvc.perform(get("/api/detect/admin/alerts"))
                .andExpect(status().isUnauthorized());

        String analystToken = jwtService.generateToken("analyst@sids.local", "ANALYST");
        mockMvc.perform(get("/api/detect/admin/alerts")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/detect/admin/analytics")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isForbidden());

        String adminToken = jwtService.generateToken("admin@sids.local", "ADMIN");
        mockMvc.perform(get("/api/detect/admin/alerts")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/detect/admin/analytics")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUsers", greaterThanOrEqualTo(2)));
    }

    @Test
    void scanExtractsRealSourceIpAndEnforcesHttpIpBlock() throws Exception {
        String analystToken = jwtService.generateToken("analyst@sids.local", "ANALYST");
        String adminToken = jwtService.generateToken("admin@sids.local", "ADMIN");

        String csv = "Source IP,flow_duration,total_packets,total_bytes,label\n"
                + "203.0.113.55,95000,900,60000,DDoS\n"
                + "10.0.0.5,2500,12,1400,BENIGN\n";
        MockMultipartFile file = new MockMultipartFile(
                "file", "attack_with_ip.csv", "text/csv", csv.getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/api/detect/scan")
                        .file(file)
                        .param("attackType", "AUTO_DETECT")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attackType").value("DDoS"))
                .andExpect(jsonPath("$.blockedAttackerIp").value("203.0.113.55"))
                .andExpect(jsonPath("$.sourceIpExtracted").value(true));

        // Requests from blocked IP are rejected with 403 by IpBlockingFilter
        mockMvc.perform(post("/api/auth/login")
                        .header("X-Forwarded-For", "203.0.113.55")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"analyst@sids.local\",\"password\":\"analyst123\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value("BLOCKED_BY_SIDS_IPS"));

        // Admin unblocks IP, restoring access
        mockMvc.perform(post("/api/detect/admin/unblock-ip")
                        .param("ip", "203.0.113.55")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/login")
                        .header("X-Forwarded-For", "203.0.113.55")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"analyst@sids.local\",\"password\":\"analyst123\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void scanInspectsColumnsAndDetectsUnlabeledAttackWithoutSimulationParam() throws Exception {
        String analystToken = jwtService.generateToken("analyst@sids.local", "ANALYST");
        String adminToken = jwtService.generateToken("admin@sids.local", "ADMIN");

        String csv = "Source IP,Flow Duration,Total Fwd Packets,Total Length of Fwd Packets,SYN Flag Count\n"
                + "198.51.100.88,1200,4,48,1\n"
                + "10.0.0.5,2500,12,1800,0\n";
        MockMultipartFile file = new MockMultipartFile(
                "file", "unlabeled_cic.csv", "text/csv", csv.getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/api/detect/scan")
                        .file(file)
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.datasetFormat").value("CIC-IDS2017 Flow Dataset"))
                .andExpect(jsonPath("$.totalColumns").value(5))
                .andExpect(jsonPath("$.scannedColumns", hasSize(5)))
                .andExpect(jsonPath("$.attackType").value("PortScan"))
                .andExpect(jsonPath("$.blockedAttackerIp").value("198.51.100.88"));

        // Clean up blocked IP
        mockMvc.perform(post("/api/detect/admin/unblock-ip")
                        .param("ip", "198.51.100.88")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
    }

    @Test
    void adminCanSuspendAndReactivateUserAccount() throws Exception {
        String adminToken = jwtService.generateToken("admin@sids.local", "ADMIN");

        // Register a temporary user
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Temp Operator\",\"email\":\"temp_op@sids.local\",\"password\":\"pass123\"}"))
                .andExpect(status().isOk());

        User tempUser = userRepository.findByEmail("temp_op@sids.local").orElseThrow();
        String tempToken = jwtService.generateToken(tempUser.getEmail(), tempUser.getRole());

        // Admin suspends user
        mockMvc.perform(post("/api/auth/users/" + tempUser.getId() + "/toggle-status")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));

        // Suspended user cannot log in or call authenticated routes
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"temp_op@sids.local\",\"password\":\"pass123\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/detect/my-alerts")
                        .header("Authorization", "Bearer " + tempToken))
                .andExpect(status().isForbidden());

        // Admin reactivates user
        mockMvc.perform(post("/api/auth/users/" + tempUser.getId() + "/toggle-status")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true));

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"temp_op@sids.local\",\"password\":\"pass123\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void adminAlertsAndAnalyticsStoreUserCsvAttackWithSourceIpAndMessage() throws Exception {
        String analystToken = jwtService.generateToken("analyst@sids.local", "ANALYST");
        String adminToken = jwtService.generateToken("admin@sids.local", "ADMIN");

        String csvContent = "Source IP,Flow Duration,Total Fwd Packets,Total Length of Fwd Packets,Label\n" +
                "198.51.100.77,500,1200,90000,DDoS\n" +
                "10.0.0.5,12000,6,640,BENIGN\n";
        MockMultipartFile file = new MockMultipartFile("file", "real_ddos_capture.csv", "text/csv", csvContent.getBytes());

        mockMvc.perform(multipart("/api/detect/scan")
                        .file(file)
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attackType").value("DDoS"))
                .andExpect(jsonPath("$.blockedAttackerIp").value("198.51.100.77"))
                .andExpect(jsonPath("$.adminAlertSent").value(true));

        mockMvc.perform(get("/api/detect/admin/alerts")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].attackType").value("DDoS"))
                .andExpect(jsonPath("$[0].detectedByEmail").value("analyst@sids.local"))
                .andExpect(jsonPath("$[0].sourceIp").value("198.51.100.77"))
                .andExpect(jsonPath("$[0].message").isNotEmpty());

        mockMvc.perform(get("/api/detect/admin/analytics")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalAlerts").isNumber());

        // Clean up test IP ban
        mockMvc.perform(post("/api/detect/admin/unblock-ip")
                        .param("ip", "198.51.100.77")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
    }

    @Test
    void labeledBenignFlowsAreNotFalselyFlaggedByFallbackHeuristics() throws Exception {
        String analystToken = jwtService.generateToken("analyst@sids.local", "ANALYST");

        // Benign rows with tiny packets (would look like PortScan) and huge bytes/packets (would look like DDoS)
        // alongside one FTP-Patator Brute Force row
        String csvContent = "Destination Port,Flow Duration,Total Fwd Packets,Total Length of Fwd Packets,Label\n" +
                "53,200,2,80,BENIGN\n" +
                "443,120000,900,80000,BENIGN\n" +
                "21,14000,72,9500,FTP-Patator\n";
        MockMultipartFile file = new MockMultipartFile(
                "file", "tuesday_bruteforce_only.csv", "text/csv", csvContent.getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(multipart("/api/detect/scan")
                        .file(file)
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attackType").value("Brute Force"))
                .andExpect(jsonPath("$.suspiciousPackets").value(1))
                .andExpect(jsonPath("$.attackBreakdown['Brute Force']").value(1))
                .andExpect(jsonPath("$.attackBreakdown.PortScan").doesNotExist())
                .andExpect(jsonPath("$.attackBreakdown.DDoS").doesNotExist())
                .andExpect(jsonPath("$.attackBreakdown.DoS").doesNotExist());
    }
}
