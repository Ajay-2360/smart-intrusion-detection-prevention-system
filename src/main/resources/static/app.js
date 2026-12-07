const API_BASE = "";
const PYTHON_ML_URL = "http://localhost:8000";
const SESSION_KEY = "sids_auth_session";

let currentUser = null;
let authToken = null;
let allAlertsCache = [];
let lastScanResult = null;
let activeAlertFilter = "ALL";
let currentPage = "scanner";
let adminAutoRefreshTimer = null;
let adminBadgeTimer = null;

const PAGE_TIPS = {
  "scanner": "Upload any cybersecurity CSV file to scan its columns, classify the attack with ML, and isolate hostile sources.",
  "history": "Review every threat detected during your personal dataset scans.",
  "user-profile": "Manage your account credentials and review security hygiene checks.",
  "soc-analytics": "Monitor global attack patterns, severity distribution, and stored user & threat logs.",
  "soc-alerts": "Filter alerts by severity or review pending incidents and acknowledge them in one click.",
  "soc-firewall": "Manually block suspicious IPs or lift active IPS bans enforced by IpBlockingFilter.",
  "soc-users": "Control user accounts: suspend compromised users, change roles, or remove accounts."
};

document.addEventListener("DOMContentLoaded", () => {
  initDropzoneDragAndDrop("dropZone", "csvFile", onFileSelected);
  restoreSession();
  checkPythonMlHeartbeat();
  setInterval(checkPythonMlHeartbeat, 15000);
});

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }
  return headers;
}

function restoreSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed && parsed.token && parsed.user) {
      authToken = parsed.token;
      currentUser = parsed.user;
      applyRoleDashboard();
    }
  } catch (e) {
    sessionStorage.removeItem(SESSION_KEY);
  }
}

function toggleSidebar() {
  document.getElementById("sidebarNav").classList.toggle("open");
}

function switchPage(pageId) {
  const isAdmin = isCurrentUserAdmin();
  const userPages = new Set(["scanner", "history", "user-profile"]);
  const adminPages = new Set(["soc-analytics", "soc-alerts", "soc-firewall", "soc-users"]);

  if (isAdmin && !adminPages.has(pageId)) pageId = "soc-analytics";
  if (!isAdmin && !userPages.has(pageId)) pageId = "scanner";

  currentPage = pageId;
  document.querySelectorAll(".page-view").forEach(el => el.classList.add("hidden"));
  const target = document.getElementById(`page-${pageId}`);
  if (target) target.classList.remove("hidden");

  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.page === pageId);
  });

  const tipEl = document.getElementById("sidebarTipText");
  if (tipEl && PAGE_TIPS[pageId]) {
    tipEl.textContent = PAGE_TIPS[pageId];
  }

  document.getElementById("sidebarNav").classList.remove("open");

  if (pageId === "scanner") runConnectionCheck(false);
  if (pageId === "user-profile") populateUserProfile();
  if (pageId === "history") loadMyAlerts();
  if (pageId === "soc-analytics") loadAdminAnalytics();
  if (pageId === "soc-alerts") { loadAdminAlerts(); loadBlockedIps(); toggleAutoRefresh(true); }
  if (pageId === "soc-firewall") loadBlockedIps();
  if (pageId === "soc-users") loadAdminUsers();
}

function initDropzoneDragAndDrop(zoneId, inputId, callback) {
  const dropZone = document.getElementById(zoneId);
  const fileInput = document.getElementById(inputId);
  if (!dropZone || !fileInput) return;

  ["dragenter", "dragover"].forEach(evt => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.add("drag-active");
    });
  });

  ["dragleave", "drop"].forEach(evt => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.remove("drag-active");
    });
  });

  dropZone.addEventListener("drop", (e) => {
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files.length > 0) {
      fileInput.files = files;
      callback(fileInput);
    }
  });
}

function togglePasswordVisibility(inputId, btn) {
  const input = document.getElementById(inputId);
  const icon = btn.querySelector("i");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  if (icon) {
    icon.className = show ? "fa-solid fa-eye-slash" : "fa-solid fa-eye";
  }
}

function showAuthError(message) {
  const el = document.getElementById("authInlineError");
  if (!el) return;
  el.textContent = message;
  el.classList.remove("hidden");
}

function clearAuthError() {
  const el = document.getElementById("authInlineError");
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
}

function showToast(title, message, type = "info") {
  const container = document.getElementById("toastContainer");
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `<strong>${escapeHtml(title)}</strong><div style="font-size:12px;margin-top:3px;color:var(--text-muted);">${escapeHtml(message)}</div>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4000);
}

async function checkPythonMlHeartbeat() {
  const dot = document.getElementById("mlDot");
  const txt = document.getElementById("mlStatusText");
  if (!dot || !txt) return;
  try {
    const res = await fetch(`${PYTHON_ML_URL}/`);
    if (res.ok) {
      dot.className = "dot pulse-blue";
      txt.textContent = "Online (8000)";
      txt.style.color = "var(--cyan)";
    } else {
      throw new Error();
    }
  } catch (e) {
    dot.className = "dot pulse-red";
    txt.textContent = "Offline";
    txt.style.color = "var(--rose)";
  }
}

function switchAuthTab(tab) {
  clearAuthError();
  const isLogin = tab === "login";
  document.getElementById("loginForm").classList.toggle("hidden", !isLogin);
  document.getElementById("registerForm").classList.toggle("hidden", isLogin);
  document.getElementById("tabLoginBtn").className = isLogin ? "auth-tab-btn active" : "auth-tab-btn";
  document.getElementById("tabRegisterBtn").className = !isLogin ? "auth-tab-btn active" : "auth-tab-btn";
}

function quickLogin(role) {
  if (role === "admin") {
    document.getElementById("loginEmail").value = "admin@sids.local";
    document.getElementById("loginPassword").value = "admin123";
  } else {
    document.getElementById("loginEmail").value = "analyst@sids.local";
    document.getElementById("loginPassword").value = "analyst123";
  }
  loginUser();
}

async function loginUser() {
  clearAuthError();
  const email = document.getElementById("loginEmail").value.trim();
  const password = document.getElementById("loginPassword").value.trim();

  if (!email || !password) {
    const msg = "Please enter both email and password.";
    showAuthError(msg);
    showToast("Login Failed", msg, "danger");
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password })
    });
    const data = await res.json();

    if (!res.ok || !data.user || !data.token) {
      const msg = data.message || "Invalid email or password.";
      showAuthError(msg);
      showToast("Access Denied", msg, "danger");
      return;
    }

    currentUser = data.user;
    authToken = data.token;
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({ token: authToken, user: currentUser }));
    showToast("Signed In", `Welcome, ${currentUser.fullName || currentUser.email}`, "success");
    applyRoleDashboard();
  } catch (err) {
    const msg = "Backend service is unreachable.";
    showAuthError(msg);
    showToast("Server Offline", msg, "danger");
  }
}

async function registerUser() {
  clearAuthError();
  const fullName = document.getElementById("regName").value.trim();
  const email = document.getElementById("regEmail").value.trim();
  const password = document.getElementById("regPassword").value.trim();

  try {
    const res = await fetch(`${API_BASE}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fullName, email, password })
    });
    const data = await res.json();

    if (!res.ok) {
      const msg = data.message || "Could not register.";
      showAuthError(msg);
      showToast("Registration Failed", msg, "danger");
      return;
    }

    showToast("Account Created", "Signing you in...", "success");
    switchAuthTab("login");
    document.getElementById("loginEmail").value = email;
    document.getElementById("loginPassword").value = password;
    loginUser();
  } catch (err) {
    showAuthError(err.message);
    showToast("Error", err.message, "danger");
  }
}

function logout() {
  currentUser = null;
  authToken = null;
  sessionStorage.removeItem(SESSION_KEY);
  stopAutoRefresh();
  stopAdminBadgeHeartbeat();
  document.getElementById("authSection").classList.remove("hidden");
  document.getElementById("appShell").classList.add("hidden");
  document.getElementById("mobileMenuBtn").classList.add("hidden");
  document.getElementById("logoutBtn").classList.add("hidden");
  document.getElementById("userProfile").classList.add("hidden");
  document.getElementById("adminHeartbeats").classList.add("hidden");
  document.getElementById("userShieldPill").classList.add("hidden");
  showToast("Signed Out", "Session closed securely.", "info");
}

function isCurrentUserAdmin() {
  if (!currentUser) return false;
  return (currentUser.role || "").toUpperCase() === "ADMIN" ||
         (currentUser.email || "").toLowerCase() === "admin@sids.local";
}

function applyRoleDashboard() {
  document.getElementById("authSection").classList.add("hidden");
  document.getElementById("appShell").classList.remove("hidden");
  document.getElementById("mobileMenuBtn").classList.remove("hidden");
  document.getElementById("logoutBtn").classList.remove("hidden");
  document.getElementById("userProfile").classList.remove("hidden");

  const isAdmin = isCurrentUserAdmin();
  document.getElementById("userEmailDisplay").textContent = isAdmin ? currentUser.email : (currentUser.fullName || currentUser.email);
  document.getElementById("userRoleBadge").textContent = isAdmin ? "ADMIN SOC" : "USER";
  document.getElementById("brandSubtitle").textContent = isAdmin
    ? "Security Operations Center & IPS Command"
    : "Smart Threat Scanner & Personal Shield";

  document.getElementById("adminHeartbeats").classList.toggle("hidden", !isAdmin);
  document.getElementById("userShieldPill").classList.toggle("hidden", isAdmin);

  document.getElementById("adminNavGroup").classList.toggle("hidden", !isAdmin);
  document.getElementById("userNavGroup").classList.toggle("hidden", isAdmin);

  if (isAdmin) {
    loadAdminAlerts();
    loadBlockedIps();
    startAdminBadgeHeartbeat();
    switchPage("soc-analytics");
  } else {
    stopAdminBadgeHeartbeat();
    switchPage("scanner");
  }
}

// =========================================================
// USER FUNCTIONS: CONNECTION CHECK, SCANNER, LIVE, HISTORY, PROFILE
// =========================================================
async function runConnectionCheck(notify = false) {
  if (!authToken) return;
  try {
    const res = await fetch(`${API_BASE}/api/detect/user/connection-check`, {
      headers: authHeaders()
    });
    if (!res.ok) return;
    const data = await res.json();
    const ipEl = document.getElementById("userClientIp");
    if (ipEl) ipEl.textContent = data.clientIp || "Protected";
    if (notify) {
      showToast("Connection Verified", `Your connection (${data.clientIp}) is clean and protected.`, "success");
    }
  } catch (e) {
    // ignore background error
  }
}

function onFileSelected(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  document.getElementById("dropFileName").textContent = file.name;
  const sizeLabel = file.size >= 1024 * 1024
    ? `${(file.size / (1024 * 1024)).toFixed(1)} MB`
    : `${Math.max(1, Math.round(file.size / 1024))} KB`;
  document.getElementById("dropFileMeta").textContent = `Selected \u2022 ${sizeLabel} (.csv)`;
  document.getElementById("clearFileBtn").classList.remove("hidden");
}

function clearSelectedFile() {
  const fileInput = document.getElementById("csvFile");
  fileInput.value = "";
  document.getElementById("dropFileName").textContent = "Drop any cybersecurity CSV file here, or click to browse";
  document.getElementById("dropFileMeta").textContent = "Auto-scans columns across CIC-IDS2017, NSL-KDD, UNSW-NB15, Wireshark & custom flow logs (.csv)";
  document.getElementById("clearFileBtn").classList.add("hidden");
}

async function scanCsvFile() {
  const fileInput = document.getElementById("csvFile");
  const file = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
  const userEmail = currentUser ? currentUser.email : "analyst@sids.local";

  if (!file) {
    showToast("Select a CSV File", "Please choose a cybersecurity CSV file to scan.", "danger");
    return;
  }

  const btn = document.getElementById("scanBtn");
  btn.disabled = true;
  btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Scanning Columns &amp; Flows...`;

  await executeScan(file, userEmail);
  btn.disabled = false;
  btn.innerHTML = `<i class="fa-solid fa-microchip"></i> Scan Columns &amp; Detect Attack`;
}

async function executeScan(file, userEmail) {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("userEmail", userEmail);

  try {
    const res = await fetch(`${API_BASE}/api/detect/scan`, {
      method: "POST",
      headers: authHeaders(),
      body: formData
    });
    const data = await res.json();
    lastScanResult = data;

    document.getElementById("jsonOutput").textContent = JSON.stringify(data, null, 2);

    if (res.status === 401 || res.status === 403) {
      showToast("Session Denied", data.message || "Please sign in again.", "danger");
      return;
    }

    if (res.ok) {
      const isAttack = Boolean(data.isAttack ?? (data.suspiciousPackets > 0));
      updateThreatVisualizer(data, isAttack);

      if (isAttack) {
        showToast("Threat Isolated", `${data.attackType} detected (${data.confidence}). Hostile source blocked.`, "danger");
      } else {
        showToast("Scan Clean", "No malicious traffic found.", "success");
      }
    } else {
      showToast("Scan Failed", data.message || "Could not analyze CSV.", "danger");
    }
  } catch (err) {
    showToast("Network Error", err.message, "danger");
  }
}

function updateThreatVisualizer(data, isAttack) {
  const banner = document.getElementById("userThreatBanner");
  const assessBadge = document.getElementById("assessBadge");
  const summaryEl = document.getElementById("plainSummaryText");

  const breakdownEntries = data.attackBreakdown ? Object.entries(data.attackBreakdown) : [];
  const kpiThreatText = breakdownEntries.length > 1
    ? `${data.attackType} (+${breakdownEntries.length - 1} more)`
    : (data.attackType || "BENIGN");
  const assessThreatText = breakdownEntries.length > 1
    ? breakdownEntries.map(([k, v]) => `${k} (${v})`).join(", ")
    : (data.attackType || "BENIGN");

  const totalRows = Number(data.totalRowsScanned || 0);
  const suspicious = Number(data.suspiciousPackets || 0);

  document.getElementById("kpiThreat").textContent = kpiThreatText;
  document.getElementById("kpiEngine").textContent = data.datasetFormat || "ML Classifier";
  document.getElementById("kpiFlows").textContent = String(suspicious);
  document.getElementById("kpiFlowSub").textContent = `${suspicious} of ${totalRows} flows flagged`;
  document.getElementById("kpiAction").textContent = isAttack ? "Isolated" : "Allowed";
  document.getElementById("kpiTargetIp").textContent = isAttack ? `Source: ${data.blockedAttackerIp}` : "Normal traffic";

  document.getElementById("assessThreat").textContent = assessThreatText;
  document.getElementById("assessConf").textContent = data.confidence || "98.5%";
  document.getElementById("assessIp").textContent = data.blockedAttackerIp || "None";
  document.getElementById("assessMitigation").textContent = isAttack ? "Threat Blocked" : "Passed";

  if (isAttack) {
    const ipOrigin = data.sourceIpExtracted ? "extracted from CSV" : "identified by shield";
    summaryEl.textContent = `Scanned ${data.totalColumns || 0} column(s) (${data.datasetFormat || "Flow CSV"}). Detected ${suspicious} malicious flow(s) out of ${totalRows} (${data.confidence}). Source ${data.blockedAttackerIp} (${ipOrigin}) was blocked and saved to your history.`;
    banner.classList.remove("hidden");
    document.getElementById("bannerTitle").textContent = `${data.severity || 'CRITICAL'} INTRUSION DETECTED: ${data.attackType}`;
    document.getElementById("bannerDesc").textContent = `Detected ${suspicious} suspicious flow(s) with ${data.confidence} confidence. Source ${data.blockedAttackerIp} was automatically blocked.`;
    assessBadge.className = "assessment-status danger";
    assessBadge.innerHTML = `<i class="fa-solid fa-ban"></i> <span>THREAT DETECTED \u2014 SOURCE BLOCKED</span>`;
  } else {
    summaryEl.textContent = `Scanned ${data.totalColumns || 0} column(s) (${data.datasetFormat || "Flow CSV"}). All ${totalRows} network flow(s) matched normal baseline traffic (${data.confidence} confidence).`;
    banner.classList.add("hidden");
    assessBadge.className = "assessment-status safe";
    assessBadge.innerHTML = `<i class="fa-solid fa-shield-check"></i> <span>CLEAN TRAFFIC \u2014 NO THREATS FOUND</span>`;
  }

  renderScannedSchema(data);
  renderAttackBreakdown(data);
}

function renderScannedSchema(data) {
  const box = document.getElementById("schemaScanBox");
  const formatBadge = document.getElementById("datasetFormatBadge");
  const totalColsText = document.getElementById("totalColsText");
  const mappedGrid = document.getElementById("mappedColsGrid");
  const colsPills = document.getElementById("scannedColsPills");
  if (!box) return;

  const scanned = Array.isArray(data.scannedColumns) ? data.scannedColumns : [];
  const totalCols = Number(data.totalColumns || scanned.length || 0);
  const mapped = data.mappedColumns || {};

  if (totalCols === 0 && Object.keys(mapped).length === 0) {
    box.classList.add("hidden");
    return;
  }

  formatBadge.textContent = data.datasetFormat || "Cybersecurity CSV";
  totalColsText.textContent = `${totalCols} column${totalCols === 1 ? "" : "s"} scanned`;

  const mappedEntries = Object.entries(mapped);
  mappedGrid.innerHTML = mappedEntries.length > 0
    ? mappedEntries.map(([feature, csvCol]) => `
        <span class="mapped-chip">
          <span class="mapped-key">${escapeHtml(feature)}</span>
          <i class="fa-solid fa-arrow-right"></i>
          <strong>${escapeHtml(csvCol)}</strong>
        </span>
      `).join("")
    : `<span class="muted-meta">Matched via row-level text &amp; numeric flow inspection</span>`;

  colsPills.innerHTML = scanned.slice(0, 18).map(col =>
    `<span class="col-pill">${escapeHtml(col)}</span>`
  ).join("") + (totalCols > 18 ? `<span class="col-pill col-pill-more">+${totalCols - 18} more</span>` : "");

  box.classList.remove("hidden");
}

function getBreakdownColor(label) {
  const upper = label.toUpperCase();
  if (upper === "BENIGN") return "#059669";
  if (upper.includes("DOS") || upper.includes("UNKNOWN") || upper.includes("ZERO-DAY") || upper.includes("SQL") || upper.includes("RANSOMWARE") || upper.includes("EXPLOIT")) return "#e11d48";
  if (upper.includes("PORTSCAN") || upper.includes("BRUTE")) return "#d97706";
  return "#0284c7";
}

function renderAttackBreakdown(data) {
  const box = document.getElementById("breakdownBox");
  const bar = document.getElementById("breakdownBar");
  const pills = document.getElementById("breakdownPills");
  const totalText = document.getElementById("breakdownTotalText");

  const totalRows = Number(data.totalRowsScanned || 0);
  const suspicious = Number(data.suspiciousPackets || 0);
  if (totalRows <= 0) {
    box.classList.add("hidden");
    return;
  }

  const segments = [];
  if (data.attackBreakdown) {
    for (const [k, v] of Object.entries(data.attackBreakdown)) {
      if (Number(v) > 0) segments.push([k, Number(v)]);
    }
  } else if (suspicious > 0 && data.attackType) {
    segments.push([data.attackType, suspicious]);
  }
  const benignCount = Math.max(0, totalRows - suspicious);
  if (benignCount > 0) {
    segments.push(["BENIGN", benignCount]);
  }

  bar.innerHTML = "";
  pills.innerHTML = "";
  totalText.textContent = `${totalRows} flow${totalRows === 1 ? "" : "s"}`;

  segments.forEach(([label, count]) => {
    const pct = Math.round((count / totalRows) * 100);
    const color = getBreakdownColor(label);

    const seg = document.createElement("div");
    seg.className = "breakdown-segment";
    seg.style.width = `${Math.max(pct, 3)}%`;
    seg.style.background = color;
    seg.title = `${label}: ${count} (${pct}%)`;
    bar.appendChild(seg);

    const pill = document.createElement("span");
    pill.className = "breakdown-pill";
    pill.innerHTML = `<span class="breakdown-dot" style="background:${color};"></span>${escapeHtml(label)}: <strong>${count}</strong> (${pct}%)`;
    pills.appendChild(pill);
  });

  box.classList.remove("hidden");
}

function toggleRawJson() {
  const container = document.getElementById("jsonTerminalContainer");
  const btn = document.getElementById("toggleJsonBtn");
  const isHidden = container.classList.toggle("hidden");
  btn.innerHTML = isHidden
    ? `<i class="fa-solid fa-code"></i> Raw JSON`
    : `<i class="fa-solid fa-eye-slash"></i> Hide JSON`;
}

function downloadJsonReport() {
  const payload = lastScanResult
    ? JSON.stringify(lastScanResult, null, 2)
    : document.getElementById("jsonOutput").textContent;
  const blob = new Blob([payload], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `sids_scan_report_${Date.now()}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast("Exported", "Scan report downloaded.", "success");
}

function populateUserProfile() {
  if (!currentUser) return;
  document.getElementById("profFullName").textContent = currentUser.fullName || "User";
  document.getElementById("profEmail").textContent = currentUser.email || "";
  document.getElementById("profRole").textContent = currentUser.role || "ANALYST";
}

async function changeMyPassword() {
  const curEl = document.getElementById("curPasswordInput");
  const newEl = document.getElementById("newPasswordInput");
  const currentPassword = curEl.value.trim();
  const newPassword = newEl.value.trim();

  try {
    const res = await fetch(`${API_BASE}/api/auth/change-password`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ currentPassword, newPassword })
    });
    const data = await res.json();
    if (res.ok) {
      curEl.value = "";
      newEl.value = "";
      showToast("Password Updated", data.message || "Password changed successfully.", "success");
    } else {
      showToast("Update Failed", data.message || "Could not update password.", "danger");
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

async function loadMyAlerts() {
  const listEl = document.getElementById("analystHistoryList");
  if (!listEl || !authToken) return;
  try {
    const res = await fetch(`${API_BASE}/api/detect/my-alerts`, {
      headers: authHeaders()
    });
    if (!res.ok) return;
    const alerts = await res.json();
    if (!alerts || alerts.length === 0) {
      listEl.innerHTML = `<div class="empty-state">No threats detected in your personal scan history yet.</div>`;
      return;
    }
    listEl.innerHTML = alerts.slice(0, 20).map(a => `
      <div class="history-item">
        <div>
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;flex-wrap:wrap;">
            <span class="incident-badge ${a.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${escapeHtml(a.severity)}</span>
            <strong>${escapeHtml(a.attackType)}</strong>
            <span style="font-size:11.5px;color:var(--text-muted);">${new Date(a.detectedAt).toLocaleString()}</span>
          </div>
          <div style="font-size:12px;color:var(--text-muted);">File: ${escapeHtml(a.fileName)} &bull; Suspicious Flows: ${a.matchedRecords} &bull; Confidence: ${a.confidence}%</div>
        </div>
        <span class="badge-role" style="background:${a.acknowledged ? 'var(--emerald-bg)' : 'var(--rose-bg)'};color:${a.acknowledged ? 'var(--emerald)' : 'var(--rose)'};border:1px solid ${a.acknowledged ? 'rgba(5,150,105,0.3)' : 'rgba(225,29,72,0.3)'};">
          ${a.acknowledged ? 'RESOLVED' : 'BLOCKED'}
        </span>
      </div>
    `).join("");
  } catch (err) {
    listEl.innerHTML = `<div class="empty-state">Unable to load scan history.</div>`;
  }
}

function startAdminBadgeHeartbeat() {
  stopAdminBadgeHeartbeat();
  adminBadgeTimer = setInterval(() => {
    if (!isCurrentUserAdmin() || !authToken) return;
    loadAdminAlerts();
    loadBlockedIps();
    if (currentPage === "soc-analytics") {
      loadAdminAnalytics();
    }
  }, 8000);
}

function stopAdminBadgeHeartbeat() {
  if (adminBadgeTimer) {
    clearInterval(adminBadgeTimer);
    adminBadgeTimer = null;
  }
}

// =========================================================
// ADMIN VIEW 1: SOC ANALYTICS
// =========================================================
async function loadAdminAnalytics() {
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/analytics`, {
      headers: authHeaders()
    });
    if (!res.ok) return;
    const data = await res.json();

    document.getElementById("anTotalAlerts").textContent = String(data.totalAlerts || 0);
    document.getElementById("anTotalFlows").textContent = `${data.totalSuspiciousFlows || 0} suspicious flows`;
    document.getElementById("anPendingAlerts").textContent = String(data.pendingAlerts || 0);
    document.getElementById("anAvgConf").textContent = `Avg confidence: ${data.averageConfidence || 0}%`;
    document.getElementById("anBlockedIps").textContent = String(data.activeBlockedIps || 0);
    document.getElementById("anTotalUsers").textContent = String(data.totalUsers || 0);
    document.getElementById("anActiveUsers").textContent = `${data.activeUsers || 0} active (${data.suspendedUsers || 0} suspended)`;

    renderAnalyticsAttackChart(data.attacksByType || {}, Number(data.totalAlerts || 0));
    renderAnalyticsSeverityAndOperators(data.alertsBySeverity || {}, data.alertsByOperator || {});
    renderAnalyticsRecentLogs(allAlertsCache);
  } catch (err) {
    showToast("Analytics Error", "Failed to load SOC analytics.", "danger");
  }
}

function renderAnalyticsRecentLogs(alerts) {
  const listEl = document.getElementById("analyticsRecentLogsList");
  if (!listEl) return;
  if (!alerts || alerts.length === 0) {
    listEl.innerHTML = `<div class="empty-state">No stored attacks yet.</div>`;
    return;
  }
  listEl.innerHTML = alerts.slice(0, 12).map(a => `
    <div class="incident-card">
      <div>
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;flex-wrap:wrap;">
          <span class="incident-badge ${a.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${escapeHtml(a.severity)}</span>
          <strong>${escapeHtml(a.attackType)}</strong>
          ${a.sourceIp ? `<span style="font-family:var(--font-mono);font-size:12px;color:var(--cyan);">Attacker: ${escapeHtml(a.sourceIp)}</span>` : ""}
          <span style="font-size:11.5px;color:var(--text-muted);">${new Date(a.detectedAt).toLocaleString()}</span>
        </div>
        <div style="font-size:13px;color:var(--text-main);margin-bottom:3px;">${escapeHtml(a.message)}</div>
        <div style="font-size:11.5px;color:var(--text-dim);">User / Guard: <strong>${escapeHtml(a.detectedByEmail)}</strong> &bull; Source/File: ${escapeHtml(a.fileName)} &bull; Flows: ${a.matchedRecords}</div>
      </div>
      <span class="badge-role" style="background:${a.acknowledged ? 'var(--emerald-bg)' : 'var(--rose-bg)'};color:${a.acknowledged ? 'var(--emerald)' : 'var(--rose)'};border:1px solid ${a.acknowledged ? 'rgba(5,150,105,0.3)' : 'rgba(225,29,72,0.3)'};">
        ${escapeHtml(a.preventionStatus || (a.acknowledged ? 'ACKNOWLEDGED' : 'STORED'))}
      </span>
    </div>
  `).join("");
}

function renderAnalyticsAttackChart(attacksByType, totalAlerts) {
  const chartEl = document.getElementById("analyticsAttackChart");
  const entries = Object.entries(attacksByType).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    chartEl.innerHTML = `<div class="empty-state">No attack data recorded yet.</div>`;
    return;
  }

  const maxCount = Math.max(...entries.map(e => e[1]), 1);
  chartEl.innerHTML = entries.map(([attack, count]) => {
    const widthPct = Math.max(8, Math.round((count / maxCount) * 100));
    const sharePct = totalAlerts > 0 ? Math.round((count / totalAlerts) * 100) : 0;
    const color = getBreakdownColor(attack);
    return `
      <div class="chart-bar-item">
        <div class="chart-bar-label">
          <strong>${escapeHtml(attack)}</strong>
          <span>${count} incident(s) (${sharePct}%)</span>
        </div>
        <div class="chart-bar-track">
          <div class="chart-bar-fill" style="width:${widthPct}%;background:${color};"></div>
        </div>
      </div>
    `;
  }).join("");
}

function renderAnalyticsSeverityAndOperators(severityMap, operatorMap) {
  const sevBox = document.getElementById("analyticsSeverityBox");
  const opBox = document.getElementById("analyticsOperatorsBox");

  const crit = severityMap.CRITICAL || 0;
  const high = severityMap.HIGH || 0;
  const low = severityMap.LOW || 0;

  sevBox.innerHTML = `
    <div class="sev-tile sev-crit-tile"><span>CRITICAL</span><strong>${crit}</strong></div>
    <div class="sev-tile sev-high-tile"><span>HIGH</span><strong>${high}</strong></div>
    <div class="sev-tile sev-low-tile"><span>LOW</span><strong>${low}</strong></div>
  `;

  const ops = Object.entries(operatorMap).sort((a, b) => b[1] - a[1]);
  if (ops.length === 0) {
    opBox.innerHTML = `<div class="empty-state">No operator activity recorded yet.</div>`;
    return;
  }
  opBox.innerHTML = ops.map(([email, count]) => `
    <div class="operator-row">
      <span><i class="fa-solid fa-user-check"></i> ${escapeHtml(email)}</span>
      <span class="badge-role" style="background:var(--accent-soft);color:var(--cyan);border:1px solid var(--accent-border);">${count} alert(s)</span>
    </div>
  `).join("");
}

// =========================================================
// ADMIN VIEW 2: SECURITY ALERTS INBOX
// =========================================================
async function loadAdminAlerts() {
  const listEl = document.getElementById("adminAlertsList");
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/alerts`, {
      headers: authHeaders()
    });
    if (!res.ok) {
      if (listEl) listEl.innerHTML = `<div class="empty-state">Unauthorized to view alerts.</div>`;
      return;
    }
    const alerts = await res.json();
    allAlertsCache = alerts;
    renderAnalyticsRecentLogs(alerts);
    filterAlerts();
  } catch (err) {
    if (listEl) listEl.innerHTML = `<div class="empty-state">Failed to load alerts.</div>`;
  }
}

function renderAlerts(alerts) {
  const listEl = document.getElementById("adminAlertsList");
  const pendingCount = allAlertsCache.filter(a => !a.acknowledged).length;

  document.getElementById("adminTotalCount").textContent = String(allAlertsCache.length);
  document.getElementById("adminPendingCount").textContent = String(pendingCount);

  const navBadge = document.getElementById("navAlertsBadge");
  if (navBadge) {
    navBadge.textContent = String(pendingCount);
    navBadge.classList.toggle("hidden", pendingCount === 0);
  }

  if (!listEl) return;
  if (!alerts || alerts.length === 0) {
    listEl.innerHTML = `<div class="empty-state">No matching incidents found.</div>`;
    return;
  }

  listEl.innerHTML = alerts.map(a => `
    <div class="incident-card">
      <div>
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:5px;flex-wrap:wrap;">
          <span class="incident-badge ${a.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${escapeHtml(a.severity)}</span>
          <strong>${escapeHtml(a.attackType)}</strong>
          ${a.sourceIp ? `<span style="font-family:var(--font-mono);font-size:12px;color:var(--cyan);">Attacker: ${escapeHtml(a.sourceIp)}</span>` : ""}
          <span style="font-size:11.5px;color:var(--text-muted);">${new Date(a.detectedAt).toLocaleString()}</span>
        </div>
        <div style="font-size:13px;color:var(--text-main);margin-bottom:4px;">${escapeHtml(a.message)}</div>
        <div style="font-size:11.5px;color:var(--text-dim);">User / Guard: ${escapeHtml(a.detectedByEmail)} &bull; File / Vector: ${escapeHtml(a.fileName)} &bull; Flows: ${a.matchedRecords}</div>
      </div>
      <div>
        ${a.acknowledged 
          ? `<span class="badge-role" style="background:var(--emerald-bg);color:var(--emerald);border:1px solid rgba(5,150,105,0.3);">ACKNOWLEDGED</span>` 
          : `<button class="btn btn-danger btn-sm" onclick="ackAlert(${a.id})"><i class="fa-solid fa-check"></i> Acknowledge</button>`
        }
      </div>
    </div>
  `).join("");
}

function setAlertFilter(filter, btn) {
  activeAlertFilter = filter;
  document.querySelectorAll(".filter-chip").forEach(el => el.classList.remove("active"));
  if (btn) btn.classList.add("active");
  filterAlerts();
}

function filterAlerts() {
  const searchEl = document.getElementById("alertSearchInput");
  const query = searchEl ? (searchEl.value || "").toLowerCase() : "";
  const filtered = allAlertsCache.filter(a => {
    if (activeAlertFilter === "UNACK" && a.acknowledged) return false;
    if (activeAlertFilter === "CRITICAL" && (a.severity || "").toUpperCase() !== "CRITICAL") return false;
    if (activeAlertFilter === "HIGH" && (a.severity || "").toUpperCase() !== "HIGH") return false;

    if (!query) return true;
    return (a.attackType && a.attackType.toLowerCase().includes(query)) ||
           (a.sourceIp && a.sourceIp.toLowerCase().includes(query)) ||
           (a.message && a.message.toLowerCase().includes(query)) ||
           (a.fileName && a.fileName.toLowerCase().includes(query)) ||
           (a.detectedByEmail && a.detectedByEmail.toLowerCase().includes(query));
  });
  renderAlerts(filtered);
}

async function ackAlert(id) {
  try {
    await fetch(`${API_BASE}/api/detect/admin/alerts/${id}/ack`, {
      method: "POST",
      headers: authHeaders()
    });
    showToast("Incident Acknowledged", `Alert #${id} marked as handled.`, "success");
    loadAdminAlerts();
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

async function ackAllAlerts() {
  const pending = allAlertsCache.filter(a => !a.acknowledged).length;
  if (pending === 0) {
    showToast("All Clear", "No unacknowledged alerts.", "info");
    return;
  }
  if (!confirm(`Acknowledge all ${pending} pending alert(s)?`)) return;
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/alerts/ack-all`, {
      method: "POST",
      headers: authHeaders()
    });
    const data = await res.json();
    showToast("Bulk Acknowledge Complete", data.message || "All alerts acknowledged.", "success");
    loadAdminAlerts();
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

function toggleAutoRefresh(silent = false) {
  const toggle = document.getElementById("autoRefreshToggle");
  const enabled = toggle ? toggle.checked : false;
  if (adminAutoRefreshTimer) {
    clearInterval(adminAutoRefreshTimer);
    adminAutoRefreshTimer = null;
  }
  if (enabled) {
    adminAutoRefreshTimer = setInterval(() => {
      if (isCurrentUserAdmin() && currentPage === "soc-alerts") {
        loadAdminAlerts();
        loadBlockedIps();
      }
    }, 5000);
    if (!silent) {
      showToast("Auto-Refresh On", "Alerts refresh every 5 seconds.", "info");
    }
  }
}

function stopAutoRefresh() {
  if (adminAutoRefreshTimer) {
    clearInterval(adminAutoRefreshTimer);
    adminAutoRefreshTimer = null;
  }
}

// =========================================================
// ADMIN VIEW 3: IPS FIREWALL BLACKLIST
// =========================================================
async function loadBlockedIps() {
  const listEl = document.getElementById("adminBlockedList");
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/blocked-ips`, {
      headers: authHeaders()
    });
    if (!res.ok) {
      if (listEl) listEl.innerHTML = `<div class="empty-state">Unauthorized to view blacklist.</div>`;
      return;
    }
    const ips = await res.json();

    document.getElementById("adminBlockedCount").textContent = String(ips.length);
    const navBlocked = document.getElementById("navBlockedBadge");
    if (navBlocked) {
      navBlocked.textContent = String(ips.length);
      navBlocked.classList.toggle("hidden", ips.length === 0);
    }

    if (!listEl) return;
    if (!ips || ips.length === 0) {
      listEl.innerHTML = `<div class="empty-state">No active IP blocks currently enforced.</div>`;
      return;
    }

    listEl.innerHTML = ips.map(b => `
      <div class="blocked-card">
        <div>
          <strong style="color:var(--rose);font-family:var(--font-mono);font-size:14px;"><i class="fa-solid fa-ban"></i> ${escapeHtml(b.ipAddress)}</strong>
          <div style="font-size:12px;color:var(--text-muted);margin-top:4px;">${escapeHtml(b.reason)}</div>
          <div style="font-size:11px;color:var(--text-dim);margin-top:2px;">Blocked: ${new Date(b.blockedAt).toLocaleString()}</div>
        </div>
        <button class="btn btn-outline-cyan btn-sm" onclick="unblockIp('${escapeHtml(b.ipAddress)}')">
          <i class="fa-solid fa-unlock"></i> Lift Ban
        </button>
      </div>
    `).join("");
  } catch (err) {
    if (listEl) listEl.innerHTML = `<div class="empty-state">Failed to load firewall blacklist.</div>`;
  }
}

async function manualBlockIp() {
  const ipInput = document.getElementById("manualBlockIpInput");
  const reasonInput = document.getElementById("manualBlockReasonInput");
  const ip = ipInput.value.trim();
  const reason = (reasonInput && reasonInput.value.trim()) || "Blocked manually by SOC Admin";
  if (!ip) return;
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/block-ip?ip=${encodeURIComponent(ip)}&reason=${encodeURIComponent(reason)}`, {
      method: "POST",
      headers: authHeaders()
    });
    const data = await res.json();
    if (res.ok) {
      ipInput.value = "";
      if (reasonInput) reasonInput.value = "";
      showToast("IP Blacklisted", data.message || `${ip} blocked.`, "danger");
      loadBlockedIps();
    } else {
      showToast("Error", data.message || "Could not block IP.", "danger");
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

async function unblockIp(ip) {
  if (!confirm(`Lift the IPS firewall ban for ${ip}?`)) return;
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/unblock-ip?ip=${encodeURIComponent(ip)}`, {
      method: "POST",
      headers: authHeaders()
    });
    if (res.ok) {
      showToast("Firewall Updated", `IP ${ip} has been unblocked.`, "success");
      loadBlockedIps();
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

// =========================================================
// ADMIN VIEW 4: USER & ACCESS CONTROL
// =========================================================
async function loadAdminUsers() {
  const listEl = document.getElementById("adminUsersList");
  const summaryEl = document.getElementById("adminUsersSummary");
  if (!listEl) return;

  try {
    const res = await fetch(`${API_BASE}/api/auth/users`, {
      headers: authHeaders()
    });
    if (!res.ok) {
      listEl.innerHTML = `<div class="empty-state">Unauthorized to manage users.</div>`;
      return;
    }
    const users = await res.json();
    if (summaryEl) {
      const activeCount = users.filter(u => u.active).length;
      summaryEl.textContent = `${users.length} total \u2022 ${activeCount} active`;
    }

    if (!users || users.length === 0) {
      listEl.innerHTML = `<div class="empty-state">No registered users found.</div>`;
      return;
    }

    listEl.innerHTML = users.map(u => {
      const isSelf = currentUser && u.email.toLowerCase() === (currentUser.email || "").toLowerCase();
      const nextRole = u.role === "ADMIN" ? "ANALYST" : "ADMIN";
      const statusBadge = u.active
        ? `<span class="badge-role" style="background:var(--emerald-bg);color:var(--emerald);border:1px solid rgba(16,185,129,0.4);">ACTIVE</span>`
        : `<span class="badge-role" style="background:var(--rose-bg);color:var(--rose);border:1px solid rgba(244,63,94,0.4);">SUSPENDED</span>`;

      return `
        <div class="user-control-card">
          <div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
              <strong>${escapeHtml(u.fullName)}</strong>
              <span class="badge-role">${escapeHtml(u.role)}</span>
              ${statusBadge}
              ${isSelf ? `<span class="col-pill">You</span>` : ""}
            </div>
            <div style="font-size:12.5px;color:var(--text-muted);">${escapeHtml(u.email)} &bull; Threats Reported: <strong>${u.alertsReported || 0}</strong></div>
          </div>
          <div class="action-group">
            ${isSelf ? `<span class="muted-meta">Active Session</span>` : `
              <button class="btn btn-secondary btn-sm" onclick="changeUserRole(${u.id}, '${nextRole}')">
                <i class="fa-solid fa-user-tag"></i> Set ${nextRole}
              </button>
              <button class="btn ${u.active ? 'btn-amber' : 'btn-success'} btn-sm" onclick="toggleUserStatus(${u.id})">
                <i class="fa-solid ${u.active ? 'fa-user-slash' : 'fa-user-check'}"></i> ${u.active ? 'Suspend' : 'Activate'}
              </button>
              <button class="btn btn-ghost-danger btn-sm" onclick="deleteUserAccount(${u.id}, '${escapeHtml(u.email)}')">
                <i class="fa-solid fa-trash"></i>
              </button>
            `}
          </div>
        </div>
      `;
    }).join("");
  } catch (err) {
    listEl.innerHTML = `<div class="empty-state">Failed to load user accounts.</div>`;
  }
}

async function toggleUserStatus(userId) {
  try {
    const res = await fetch(`${API_BASE}/api/auth/users/${userId}/toggle-status`, {
      method: "POST",
      headers: authHeaders()
    });
    const data = await res.json();
    if (res.ok) {
      showToast("User Updated", data.message, data.active ? "success" : "danger");
      loadAdminUsers();
    } else {
      showToast("Action Blocked", data.message || "Could not update user.", "danger");
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

async function changeUserRole(userId, newRole) {
  try {
    const res = await fetch(`${API_BASE}/api/auth/users/${userId}/role?role=${encodeURIComponent(newRole)}`, {
      method: "POST",
      headers: authHeaders()
    });
    const data = await res.json();
    if (res.ok) {
      showToast("Role Updated", data.message, "success");
      loadAdminUsers();
    } else {
      showToast("Action Blocked", data.message || "Could not change role.", "danger");
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

async function deleteUserAccount(userId, email) {
  if (!confirm(`Permanently remove user account '${email}'?`)) return;
  try {
    const res = await fetch(`${API_BASE}/api/auth/users/${userId}`, {
      method: "DELETE",
      headers: authHeaders()
    });
    const data = await res.json();
    if (res.ok) {
      showToast("User Removed", data.message, "info");
      loadAdminUsers();
    } else {
      showToast("Action Blocked", data.message || "Could not remove user.", "danger");
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

// =========================================================
// DYNAMIC LIGHT / DARK THEME CONTROLLER (LIGHT DEFAULT)
// =========================================================
function applyTheme(theme) {
  const mode = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", mode);
  localStorage.setItem("sids_theme", mode);

  const icon = document.getElementById("themeToggleIcon");
  const label = document.getElementById("themeToggleLabel");
  if (icon) {
    icon.className = mode === "dark" ? "fa-solid fa-sun" : "fa-solid fa-moon";
  }
  if (label) {
    label.textContent = mode === "dark" ? "Light Mode" : "Dark Mode";
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  applyTheme(current === "dark" ? "light" : "dark");
}

(function initTheme() {
  const saved = localStorage.getItem("sids_theme") || "light";
  applyTheme(saved);
})();
