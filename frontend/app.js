// =============================================================================
// frontend/app.js - JavaScript gọi API FastAPI từ Dashboard (Giai đoạn 3)
// =============================================================================

const API_BASE = "";  // Cùng origin với backend -> KHÔNG còn CORS
let token = null;
let currentUser = null;
let charts = {};

/* -------------------------------------------------------------------------- */
/* DOM helpers                                                                */
/* -------------------------------------------------------------------------- */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function showPage(id) {
    $$(".page").forEach((p) => (p.style.display = "none"));
    $(id).style.display = "block";
}

function setActiveNav(pageName) {
    $$(".nav-item").forEach((el) => {
        el.classList.remove("active");
        if (el.dataset.page === pageName) el.classList.add("active");
    });
    $$(".page-section").forEach((s) => (s.style.display = "none"));
    $(`#page-${pageName}`).style.display = "block";
}

/* -------------------------------------------------------------------------- */
/* API client                                                                 */
/* -------------------------------------------------------------------------- */
async function apiRequest(path, options = {}) {
    const headers = {
        "Content-Type": "application/json",
        ...(options.headers || {}),
    };
    if (token) headers["Authorization"] = `Bearer ${token}`;

    const res = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers,
    });

    if (res.status === 401) {
        logout();
        throw new Error("Phiên làm việc hết hạn, vui lòng đăng nhập lại.");
    }
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Lỗi ${res.status}`);
    }
    return res.json();
}

/* -------------------------------------------------------------------------- */
/* Auth                                                                       */
/* -------------------------------------------------------------------------- */
async function login() {
    const user = $("#login-user").value.trim();
    const pass = $("#login-pass").value.trim();
    if (!user || !pass) return;

    try {
        const data = await apiRequest("/auth/token", {
            method: "POST",
            body: JSON.stringify({ username: user, password: pass }),
        });
        token = data.access_token;
        localStorage.setItem("siem_token", token);  // Lưu phiên đăng nhập
        currentUser = await apiRequest("/auth/me");

        $("#nav-user").textContent = `${currentUser.username} (${currentUser.role})`;
        showPage("#dashboard-page");
        setActiveNav("overview");
        loadOverview();
    } catch (err) {
        const errEl = $("#login-error");
        errEl.style.display = "block";
        errEl.textContent = err.message;
    }
}

function logout() {
    token = null;
    currentUser = null;
    localStorage.removeItem("siem_token");  // Xóa phiên đăng nhập
    showPage("#login-page");
    $("#login-user").value = "";
    $("#login-pass").value = "";
    $("#login-error").style.display = "none";
}

/* -------------------------------------------------------------------------- */
/* Overview                                                                   */
/* -------------------------------------------------------------------------- */
async function loadOverview() {
    if (!currentUser) return;

    try {
        const stats = await apiRequest(`/stats/${currentUser.org_id}`);
        renderKPI(stats);
        renderCharts(stats);
        loadRecentEvents();
    } catch (err) {
        console.error("loadOverview", err);
    }

    // Infrastruktur status (placeholder, gọi API health)
    try {
        await apiRequest("/health");
        $("#status-kafka").textContent = "● Hoạt động";
        $("#status-minio").textContent = "● Hoạt động";
        $("#status-postgres").textContent = "● Hoạt động";
    } catch (e) {
        $("#status-kafka").textContent = "● Ngắt kết nối";
        $("#status-minio").textContent = "● Ngắt kết nối";
        $("#status-postgres").textContent = "● Ngắt kết nối";
    }
}

function renderKPI(s) {
    const total = s.total_events || 0;
    const normal = s.normal_count || 0;
    const scan = s.scan_probe_count || 0;
    const attack = s.real_attack_count || 0;
    const pct = total ? ((normal / total) * 100).toFixed(1) : "0";

    $("#kpi-total").textContent = total.toLocaleString();
    $("#kpi-attack").textContent = attack.toLocaleString();
    $("#kpi-scan").textContent = scan.toLocaleString();
    $("#kpi-normal").textContent = normal.toLocaleString();
    $("#kpi-normal-pct").textContent = `${pct}%`;
    $("#kpi-macro-f1").textContent = "—";
    $("#kpi-eps").textContent = "—";
    $("#kpi-elapsed").textContent = "—";
}

async function loadRecentEvents() {
    try {
        const events = await apiRequest("/events?limit=10");
        const tbody = $("#recent-events-body");
        tbody.innerHTML = "";
        events.forEach((e) => {
            const cls = e.predicted_class || "Normal";
            const row = document.createElement("tr");
            row.innerHTML = `
                <td>${e.timestamp_utc ? e.timestamp_utc.slice(0, 16) : "-"}</td>
                <td>${e.source_node || "-"}</td>
                <td>${e.log_type || "-"}</td>
                <td>${e.src_ip || "-"}</td>
                <td>${e.dst_ip || "-"}</td>
                <td><span class="badge-${cls.toLowerCase().replace("/", "-")}">${e.predicted_class || "-"}</span></td>
                <td>${e.confidence != null ? (e.confidence * 100).toFixed(0) + "%" : "-"}</td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("loadRecentEvents", err);
    }
}

/* -------------------------------------------------------------------------- */
/* Charts                                                                     */
/* -------------------------------------------------------------------------- */
function renderCharts(stats) {
    const classes = ["Normal", "Scan/Probe", "Real Attack"];
    const counts = [
        stats.normal_count || 0,
        stats.scan_probe_count || 0,
        stats.real_attack_count || 0,
    ];

    // Pie chart
    if (charts.pie) { charts.pie.destroy(); charts.pie = null; }
    charts.pie = new Chart($("#chart-pie"), {
        type: "doughnut",
        data: {
            labels: classes,
            datasets: [{
                data: counts,
                backgroundColor: ["#059669", "#d97706", "#dc2626"],
                borderColor: "#fff",
                borderWidth: 2,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { font: { size: 11 } } },
                tooltip: { enabled: true },
            },
            cutout: "70%",
        },
    });

    // Bar chart (by device - placeholder from stats.top_source_ips)
    if (charts.bar) { charts.bar.destroy(); charts.bar = null; }
    const ips = (stats.top_source_ips || []).slice(0, 5);
    charts.bar = new Chart($("#chart-bar"), {
        type: "bar",
        data: {
            labels: ips.map((i) => i.ip),
            datasets: [{
                label: "Số sự kiện",
                data: ips.map((i) => i.count),
                backgroundColor: "#1e4b75",
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: { beginAtZero: true, ticks: { font: { size: 10 } } },
                x: { ticks: { font: { size: 10 } } },
            },
            plugins: { legend: { display: false } },
        },
    });
}

/* -------------------------------------------------------------------------- */
/* Events Page                                                                */
/* -------------------------------------------------------------------------- */
async function loadEvents() {
    if (!currentUser) return;
    try {
        const events = await apiRequest("/events?limit=100");
        const tbody = $("#events-table-body");
        tbody.innerHTML = "";
        events.forEach((e) => {
            const cls = e.predicted_class || "Normal";
            const row = document.createElement("tr");
            row.innerHTML = `
                <td>${e.timestamp_utc ? e.timestamp_utc.slice(0, 16) : "-"}</td>
                <td>${e.source_node || "-"}</td>
                <td>${e.log_type || "-"}</td>
                <td>${e.src_ip || "-"}</td>
                <td>${e.dst_ip || "-"}</td>
                <td>${e.dst_port || "-"}</td>
                <td><span class="badge-${cls.toLowerCase().replace("/", "-")}">${cls}</span></td>
                <td>${e.confidence != null ? (e.confidence * 100).toFixed(0) + "%" : "-"}</td>
                <td>${e.reason || "-"}</td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("loadEvents", err);
    }
}

/* -------------------------------------------------------------------------- */
/* Settings                                                                   */
/* -------------------------------------------------------------------------- */
async function loadSettings() {
    if (!currentUser) return;
    try {
        // Lấy cấu hình hiện tại (placeholder từ org)
        const org = await apiRequest(`/organizations/${currentUser.org_id}`);
        // Hiển thị thông tin cơ bản
    } catch (err) {
        console.error("loadSettings", err);
    }
}

$("#btn-save-email").addEventListener("click", async () => {
    const sender = $("#cfg-sender").value.trim();
    const appPass = $("#cfg-app-password").value.trim();
    const receiver = $("#cfg-receiver").value.trim();
    const enable = $("#cfg-enable-email").checked;
    const msgEl = $("#email-msg");

    if (!sender || !appPass || !receiver) {
        msgEl.className = "msg error";
        msgEl.textContent = "Vui lòng điền đầy đủ thông tin.";
        return;
    }

    try {
        // Gọi endpoint lưu cấu hình email (cần thêm vào backend)
        await apiRequest("/settings/email", {
            method: "POST",
            body: JSON.stringify({
                sender_email: sender,
                app_password: appPass,
                receiver_email: receiver,
                enable_real_email: enable,
            }),
        });
        msgEl.className = "msg success";
        msgEl.textContent = "Đã lưu cấu hình Email! (Cần khởi động lại FastAPI để có hiệu lực)";
    } catch (err) {
        msgEl.className = "msg error";
        msgEl.textContent = err.message;
    }
});

/* -------------------------------------------------------------------------- */
/* Device Management                                                          */
/* -------------------------------------------------------------------------- */
async function loadDevices() {
    if (!currentUser) return;
    try {
        const devices = await apiRequest("/devices");
        const stats = await apiRequest("/devices/stats");

        // Update KPI
        $("#kpi-device-total").textContent = stats.total_devices || 0;
        $("#kpi-device-online").textContent = stats.online_devices || 0;
        $("#kpi-device-offline").textContent = stats.offline_devices || 0;
        $("#kpi-device-warning").textContent = stats.warning_devices || 0;

        const tbody = $("#devices-table-body");
        tbody.innerHTML = "";
        devices.forEach((d) => {
            const statusClass = d.status === "online" ? "status-ok" : d.status === "offline" ? "status-danger" : "status-warning";
            const row = document.createElement("tr");
            row.innerHTML = `
                <td><strong>${d.name || "-"}</strong></td>
                <td>${d.device_type || "-"}</td>
                <td>${d.ip_address || "-"}</td>
                <td>${d.syslog_port || "-"}</td>
                <td>${d.syslog_protocol || "-"}</td>
                <td><span class="status-chip ${statusClass}">${d.status || "offline"}</span></td>
                <td>${d.total_events || 0}</td>
                <td>${d.alert_events || 0}</td>
                <td>${d.last_heartbeat ? d.last_heartbeat.slice(0, 16) : "Chưa có"}</td>
                <td>
                    <button class="btn-outline" style="padding:0.3rem 0.6rem; font-size:0.8rem;" onclick="editDevice(${d.id})">Sửa</button>
                    <button class="btn-outline" style="padding:0.3rem 0.6rem; font-size:0.8rem; color:var(--danger);" onclick="deleteDevice(${d.id})">Xóa</button>
                </td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("loadDevices", err);
    }
}

async function addDevice() {
    const name = $("#dev-name").value.trim();
    const type = $("#dev-type").value;
    const ip = $("#dev-ip").value.trim();
    const port = parseInt($("#dev-port").value) || 514;
    const protocol = $("#dev-protocol").value;
    const msgEl = $("#device-msg");

    if (!name || !ip) {
        msgEl.className = "msg error";
        msgEl.textContent = "Vui lòng nhập tên và IP thiết bị.";
        return;
    }

    try {
        await apiRequest("/devices", {
            method: "POST",
            body: JSON.stringify({
                name, device_type: type, ip_address: ip,
                syslog_port: port, syslog_protocol: protocol,
                config: {}
            }),
        });
        msgEl.className = "msg success";
        msgEl.textContent = "Đã thêm thiết bị thành công!";
        $("#dev-name").value = "";
        $("#dev-ip").value = "";
        $("#dev-port").value = "514";
        loadDevices();
    } catch (err) {
        msgEl.className = "msg error";
        msgEl.textContent = err.message;
    }
}

async function deleteDevice(deviceId) {
    if (!confirm("Bạn chắc chắn muốn xóa thiết bị này?")) return;
    try {
        await apiRequest(`/devices/${deviceId}`, { method: "DELETE" });
        loadDevices();
    } catch (err) {
        alert(err.message);
    }
}

async function editDevice(deviceId) {
    try {
        const device = await apiRequest(`/devices/${deviceId}`);
        $("#dev-name").value = device.name || "";
        $("#dev-type").value = device.device_type || "router";
        $("#dev-ip").value = device.ip_address || "";
        $("#dev-port").value = device.syslog_port || 514;
        $("#dev-protocol").value = device.syslog_protocol || "UDP";

        // Change add button to update temporarily
        const btn = $("#btn-add-device");
        const origText = btn.textContent;
        btn.textContent = "Cập nhật Thiết bị";
        btn.onclick = async () => {
            try {
                await apiRequest(`/devices/${deviceId}`, {
                    method: "PUT",
                    body: JSON.stringify({
                        name: $("#dev-name").value.trim(),
                        device_type: $("#dev-type").value,
                        ip_address: $("#dev-ip").value.trim(),
                        syslog_port: parseInt($("#dev-port").value) || 514,
                        syslog_protocol: $("#dev-protocol").value,
                    }),
                });
                btn.textContent = origText;
                btn.onclick = addDevice;
                $("#dev-name").value = "";
                $("#dev-ip").value = "";
                $("#dev-port").value = "514";
                loadDevices();
            } catch (err) {
                alert(err.message);
            }
        };
    } catch (err) {
        alert(err.message);
    }
}

/* -------------------------------------------------------------------------- */
/* Standard Rules                                                             */
/* -------------------------------------------------------------------------- */
async function loadStandardRules() {
    try {
        const rules = await apiRequest("/standard-rules");
        const tbody = $("#standard-rules-table-body");
        tbody.innerHTML = "";
        rules.forEach((r) => {
            const row = document.createElement("tr");
            row.innerHTML = `
                <td><strong>${r.rule_name || "-"}</strong></td>
                <td>${r.rule_type || "-"}</td>
                <td>${r.pattern || "-"}</td>
                <td>${r.technique || "-"}</td>
                <td><span class="badge-${r.predicted_class ? r.predicted_class.toLowerCase().replace("/", "-") : "normal"}">${r.predicted_class || "-"}</span></td>
                <td>${r.confidence != null ? (r.confidence * 100).toFixed(0) + "%" : "-"}</td>
                <td>${r.is_active ? "Hoạt động" : "Không"}</td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("loadStandardRules", err);
    }
}

/* -------------------------------------------------------------------------- */
/* User Detection Rules                                                       */
/* -------------------------------------------------------------------------- */
async function loadUserRules() {
    if (!currentUser) return;
    try {
        const rules = await apiRequest("/user-rules");
        const tbody = $("#user-rules-table-body");
        tbody.innerHTML = "";
        rules.forEach((r) => {
            const row = document.createElement("tr");
            const thresholdInfo = r.threshold_value ? `${r.threshold_value} lần` : "-";
            const windowInfo = r.window_sec ? `${r.window_sec}s` : "-";
            row.innerHTML = `
                <td><strong>${r.rule_name || "-"}</strong></td>
                <td>${r.rule_type || "-"}</td>
                <td>${r.pattern || "-"}</td>
                <td>${thresholdInfo} / ${windowInfo}</td>
                <td><span class="badge-${r.predicted_class ? r.predicted_class.toLowerCase().replace("/", "-") : "normal"}">${r.predicted_class || "-"}</span></td>
                <td>${r.is_active ? '<span class="status-chip status-ok">Hoạt động</span>' : '<span class="status-chip status-danger">Tắt</span>'}</td>
                <td>
                    <button class="btn-outline" style="padding:0.3rem 0.6rem; font-size:0.8rem;" onclick="editUserRule(${r.id})">Sửa</button>
                    <button class="btn-outline" style="padding:0.3rem 0.6rem; font-size:0.8rem; color:var(--danger);" onclick="deleteUserRule(${r.id})">Xóa</button>
                </td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("loadUserRules", err);
    }
}

async function addUserRule() {
    const name = $("#user-rule-name").value.trim();
    const type = $("#user-rule-type").value;
    const pattern = $("#user-rule-pattern").value.trim();
    const threshold = parseInt($("#user-rule-threshold").value) || null;
    const windowSec = parseInt($("#user-rule-window").value) || 15;
    const technique = $("#user-rule-technique").value.trim() || null;
    const predClass = $("#user-rule-class").value;
    const confidence = parseFloat($("#user-rule-confidence").value) || 0.85;
    const desc = $("#user-rule-desc").value.trim() || null;
    const msgEl = $("#user-rule-msg");

    if (!name || !pattern) {
        msgEl.className = "msg error";
        msgEl.textContent = "Vui lòng nhập tên luật và pattern.";
        return;
    }

    try {
        await apiRequest("/user-rules", {
            method: "POST",
            body: JSON.stringify({
                rule_name: name,
                rule_type: type,
                pattern: pattern,
                threshold_value: threshold,
                window_sec: windowSec,
                technique: technique,
                predicted_class: predClass,
                confidence: confidence,
                description: desc,
            }),
        });
        msgEl.className = "msg success";
        msgEl.textContent = "Đã thêm luật người dùng thành công!";
        $("#user-rule-name").value = "";
        $("#user-rule-pattern").value = "";
        $("#user-rule-threshold").value = "2";
        $("#user-rule-window").value = "15";
        $("#user-rule-technique").value = "";
        $("#user-rule-desc").value = "";
        loadUserRules();
    } catch (err) {
        msgEl.className = "msg error";
        msgEl.textContent = err.message;
    }
}

async function deleteUserRule(ruleId) {
    if (!confirm("Bạn chắc chắn muốn xóa luật này?")) return;
    try {
        await apiRequest(`/user-rules/${ruleId}`, { method: "DELETE" });
        loadUserRules();
    } catch (err) {
        alert(err.message);
    }
}

async function editUserRule(ruleId) {
    try {
        // First get the rule details (we need to fetch all and find)
        const rules = await apiRequest("/user-rules");
        const rule = rules.find(r => r.id === ruleId);
        if (!rule) {
            alert("Không tìm thấy luật.");
            return;
        }

        $("#user-rule-name").value = rule.rule_name || "";
        $("#user-rule-type").value = rule.rule_type || "pattern";
        $("#user-rule-pattern").value = rule.pattern || "";
        $("#user-rule-threshold").value = rule.threshold_value || 2;
        $("#user-rule-window").value = rule.window_sec || 15;
        $("#user-rule-technique").value = rule.technique || "";
        $("#user-rule-class").value = rule.predicted_class || "Real Attack";
        $("#user-rule-confidence").value = rule.confidence || 0.85;
        $("#user-rule-desc").value = rule.description || "";

        // Switch to user tab
        $("#btn-rules-tab-user").click();

        // Change add button to update temporarily
        const btn = $("#btn-add-user-rule");
        const origText = btn.textContent;
        btn.textContent = "Cập nhật Luật";
        btn.onclick = async () => {
            try {
                await apiRequest(`/user-rules/${ruleId}`, {
                    method: "PUT",
                    body: JSON.stringify({
                        rule_name: $("#user-rule-name").value.trim(),
                        rule_type: $("#user-rule-type").value,
                        pattern: $("#user-rule-pattern").value.trim(),
                        threshold_value: parseInt($("#user-rule-threshold").value) || null,
                        window_sec: parseInt($("#user-rule-window").value) || 15,
                        technique: $("#user-rule-technique").value.trim() || null,
                        predicted_class: $("#user-rule-class").value,
                        confidence: parseFloat($("#user-rule-confidence").value) || 0.85,
                        description: $("#user-rule-desc").value.trim() || null,
                    }),
                });
                btn.textContent = origText;
                btn.onclick = addUserRule;
                $("#user-rule-name").value = "";
                $("#user-rule-pattern").value = "";
                loadUserRules();
            } catch (err) {
                alert(err.message);
            }
        };
    } catch (err) {
        alert(err.message);
    }
}

/* -------------------------------------------------------------------------- */
/* Navigation                                                                 */
/* -------------------------------------------------------------------------- */
$$(".nav-item").forEach((el) => {
    el.addEventListener("click", () => {
        setActiveNav(el.dataset.page);
        if (el.dataset.page === "overview") loadOverview();
        if (el.dataset.page === "events") loadEvents();
        if (el.dataset.page === "settings") loadSettings();
        if (el.dataset.page === "devices") loadDevices();
        if (el.dataset.page === "rules") {
            loadStandardRules();
            loadUserRules();
        }
    });
});

/* Rules tab switching */
$("#btn-rules-tab-standard").addEventListener("click", () => {
    $("#rules-tab-standard-content").style.display = "block";
    $("#rules-tab-user-content").style.display = "none";
    $("#btn-rules-tab-standard").className = "btn-primary";
    $("#btn-rules-tab-user").className = "btn-outline";
});

$("#btn-rules-tab-user").addEventListener("click", () => {
    $("#rules-tab-standard-content").style.display = "none";
    $("#rules-tab-user-content").style.display = "block";
    $("#btn-rules-tab-standard").className = "btn-outline";
    $("#btn-rules-tab-user").className = "btn-primary";
});

/* -------------------------------------------------------------------------- */
/* Event Listeners                                                            */
/* -------------------------------------------------------------------------- */
$("#login-btn").addEventListener("click", login);
$("#login-pass").addEventListener("keypress", (e) => {
    if (e.key === "Enter") login();
});

$("#logout-btn").addEventListener("click", logout);

$("#btn-refresh").addEventListener("click", async () => {
    const btn = $("#btn-refresh");
    const orig = btn.textContent;
    btn.textContent = "Đang cập nhật...";
    btn.disabled = true;
    try {
        await apiRequest("/events?limit=1");
        loadOverview();
    } catch (e) {
        // ignore
    }
    btn.textContent = orig;
    btn.disabled = false;
});

$("#btn-apply-filter").addEventListener("click", loadEvents);

$("#btn-add-device").addEventListener("click", addDevice);
$("#btn-add-user-rule").addEventListener("click", addUserRule);

/* -------------------------------------------------------------------------- */
/* Init                                                                       */
/* -------------------------------------------------------------------------- */
// Kiểm tra xem đã có token lưu chưa (localStorage)
const savedToken = localStorage.getItem("siem_token");
if (savedToken) {
    token = savedToken;
    apiRequest("/auth/me")
        .then((u) => {
            currentUser = u;
            $("#nav-user").textContent = `${currentUser.username} (${currentUser.role})`;
            showPage("#dashboard-page");
            setActiveNav("overview");
            loadOverview();
        })
        .catch(() => logout());
} else {
    showPage("#login-page");
}
