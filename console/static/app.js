"use strict";
// Security Console front-end. All server data is inserted with textContent,
// never innerHTML, because file names, hostnames and vendors are untrusted.

const CSRF = document.querySelector('meta[name="csrf-token"]').content;
const PAGE = document.body.dataset.page;
const $ = (id) => document.getElementById(id);

const SEVERITY_CLASS = { critical: "text-bg-danger", warning: "text-bg-warning", info: "text-bg-secondary" };
const SOURCE_ICON = { integrity: "bi-file-earmark-lock", network: "bi-diagram-3", system: "bi-gear" };
const COLORS = { integrity: "#ef5f6b", network: "#f0ad4e", system: "#6c8cff", devices: "#3fc1d9" };

// ----------------------------------------------------------------- helpers
function el(tag, opts = {}, ...children) {
    const node = document.createElement(tag);
    if (opts.text !== undefined) node.textContent = opts.text;
    if (opts.cls) node.className = opts.cls;
    if (opts.title) node.title = opts.title;
    for (const c of children) if (c) node.append(c);
    return node;
}
const td = (text, cls) => el("td", { text: text ?? "–", cls });
const tdNode = (...nodes) => el("td", {}, ...nodes);
const icon = (name) => el("i", { cls: "bi " + name });

function fmtTime(iso) {
    if (!iso) return "–";
    const d = new Date(iso);
    return d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function ago(iso) {
    if (!iso) return "never";
    const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
    if (s < 60) return `${Math.round(s)}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
}
const short = (h) => (h ? h.slice(0, 12) : "–");

function setRows(tbody, rows, emptyText, cols) {
    tbody.replaceChildren(...rows);
    if (!rows.length) {
        const cell = el("td", { text: emptyText, cls: "text-body-secondary text-center py-3" });
        cell.colSpan = cols;
        tbody.append(el("tr", {}, cell));
    }
}

function setState(card, state) {
    if (!card) return;
    card.classList.remove("state-ok", "state-alert", "state-warn");
    card.classList.add("state-" + state);
}

async function api(url, method = "GET", body) {
    const opts = { method, headers: { "X-CSRF-Token": CSRF } };
    if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
    const res = await fetch(url, opts);
    if (res.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname); throw new Error("signed out"); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok && res.status !== 409) throw new Error(data.error || res.statusText);
    return data;
}

function toast(title, body, severity = "info") {
    const box = el("div", { cls: "toast align-items-center border-0 " + (SEVERITY_CLASS[severity] || "text-bg-secondary") });
    box.setAttribute("role", "alert");
    const inner = el("div", { cls: "d-flex" },
        el("div", { cls: "toast-body" }, el("strong", { text: title }), el("div", { text: body, cls: "small text-break" })));
    const close = el("button", { cls: "btn-close me-2 m-auto" });
    close.dataset.bsDismiss = "toast";
    inner.append(close);
    box.append(inner);
    $("toasts").append(box);
    const t = new bootstrap.Toast(box, { delay: severity === "critical" ? 10000 : 5000 });
    box.addEventListener("hidden.bs.toast", () => box.remove());
    t.show();
}

function eventBadge(e) {
    return el("span", { cls: "badge " + (SEVERITY_CLASS[e.severity] || "text-bg-secondary"), text: e.kind });
}
function sourceCell(e) {
    const cell = tdNode(icon(SOURCE_ICON[e.source] || "bi-dot"), document.createTextNode(" " + e.source));
    cell.className = "text-nowrap";
    return cell;
}
function eventRow(e, extra = []) {
    const row = el("tr", { cls: e.acknowledged || e.severity === "info" ? "" : "unacked" },
        td(fmtTime(e.ts), "text-nowrap small"), sourceCell(e), tdNode(eventBadge(e)), td(e.subject, "path"), ...extra);
    return row;
}

// ------------------------------------------------------------------ charts
const charts = {};
function lineChart(id, label) {
    if (!$(id) || typeof Chart === "undefined") return null;
    Chart.defaults.color = "#9aa4b2";
    Chart.defaults.borderColor = "rgba(255,255,255,.08)";
    return (charts[id] = new Chart($(id), {
        type: "line",
        data: { labels: [], datasets: [{ label, data: [], borderColor: COLORS.devices, backgroundColor: "rgba(63,193,217,.15)", fill: true, tension: .3, pointRadius: 2 }] },
        options: { maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } },
                   scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { ticks: { maxTicksLimit: 8 } } } },
    }));
}
function eventsChart() {
    if (!$("eventsChart") || typeof Chart === "undefined") return null;
    return (charts.events = new Chart($("eventsChart"), {
        type: "bar",
        data: { labels: [], datasets: ["integrity", "network", "system"].map((s) => ({ label: s, data: [], backgroundColor: COLORS[s], stack: "s" })) },
        options: { maintainAspectRatio: false, animation: false,
                   scales: { x: { stacked: true, ticks: { maxTicksLimit: 12 } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } },
    }));
}
function updateDeviceChart(history) {
    const c = charts.devicesChart;
    if (!c) return;
    c.data.labels = history.map((h) => new Date(h.started).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
    c.data.datasets[0].data = history.map((h) => h.host_count);
    c.update();
}

// ------------------------------------------------------------------- pages
const pages = {
    async dashboard() {
        const d = await api("/api/overview");
        const ia = d.integrity.unacknowledged;
        $("integrityState").textContent = ia ? `${ia} alert${ia > 1 ? "s" : ""}` : "Healthy";
        setState($("kpiIntegrity"), ia ? "alert" : "ok");
        $("filesTracked").textContent = d.integrity.files_tracked;
        $("devicesOnline").textContent = d.network.online;
        $("devicesKnown").textContent = d.network.known;
        $("scanTarget").textContent = d.network.target;
        $("demoBadge").classList.toggle("d-none", !d.network.demo);
        const total = ia + d.network.unacknowledged + d.system.unacknowledged;
        $("openAlerts").textContent = total;
        $("alertBreakdown").textContent = `${ia} integrity · ${d.network.unacknowledged} network · ${d.system.unacknowledged} system`;
        setState($("kpiAlerts"), total ? (ia ? "alert" : "warn") : "ok");
        const s = d.network.last_scan;
        if (d.network.scanning) { $("lastScan").textContent = "Scanning…"; $("lastScanSub").textContent = ""; }
        else if (s) { $("lastScan").textContent = ago(s.started); $("lastScanSub").textContent = s.status === "completed" ? `${s.host_count} hosts · ${s.trigger}` : `failed: ${s.error || ""}`; }
        else { $("lastScan").textContent = "None yet"; $("lastScanSub").textContent = ""; }

        const ec = charts.events || eventsChart();
        if (ec) {
            ec.data.labels = d.events_per_hour.labels.map((iso) =>
                new Date(iso).toLocaleTimeString([], { hour: "numeric" }));
            ["integrity", "network", "system"].forEach((s, i) => (ec.data.datasets[i].data = d.events_per_hour[s]));
            ec.update();
        }
        if (!charts.devicesChart) lineChart("devicesChart", "devices");
        updateDeviceChart(d.device_history);
        setRows($("recentEvents"), d.recent_events.map((e) => eventRow(e)), "No events yet.", 4);
    },

    async integrity() {
        const d = await api("/api/integrity");
        const open = d.events.filter((e) => !e.acknowledged && e.severity !== "info").length;
        $("integrityState").textContent = open ? `${open} alert${open > 1 ? "s" : ""}` : "Healthy";
        setState($("kpiIntegrity"), open ? "alert" : "ok");
        $("lastCheck").textContent = ago(d.last_check);
        $("filesTracked").textContent = d.files_tracked;
        $("interval").textContent = d.interval_seconds;
        $("targets").replaceChildren(...d.targets.map((t) => el("li", { text: t, cls: "text-break" })));
        setRows($("integrityEvents"), d.events.map((e) => {
            const row = el("tr", { cls: e.acknowledged ? "" : "unacked" },
                td(fmtTime(e.ts), "text-nowrap small"), tdNode(eventBadge(e)), td(e.subject, "path small"),
                td(`${short(e.detail.old_hash)} → ${short(e.detail.new_hash)}`, "hash text-nowrap"));
            return row;
        }), "No changes detected. Every file matches its baseline.", 4);
        setRows($("baselineFiles"), d.files.map((f) => el("tr", {}, td(f.path, "path small"), td(short(f.sha256), "hash"))),
            "No files tracked. Check FIM_TARGETS.", 2);
    },

    async network() {
        const d = await api("/api/network");
        const online = d.devices.filter((x) => x.online);
        $("devicesOnline").textContent = online.length;
        $("devicesKnown").textContent = d.devices.length;
        $("scanTarget").textContent = d.target;
        $("schedule").textContent = d.interval_minutes > 0 ? `auto-scan every ${d.interval_minutes} min` : "manual scans only";
        $("demoBadge").classList.toggle("d-none", !d.demo);
        const btn = $("scanNow");
        btn.disabled = d.scanning;
        btn.replaceChildren(icon(d.scanning ? "bi-hourglass-split" : "bi-broadcast"), document.createTextNode(d.scanning ? " Scanning…" : " Scan now"));
        if (!charts.devicesChart) lineChart("devicesChart", "devices");
        updateDeviceChart(d.history);
        setRows($("devices"), d.devices.map((x) => el("tr", { cls: x.online ? "" : "text-body-secondary" },
            tdNode(el("span", { cls: "dot " + (x.online ? "on" : "off"), title: x.online ? "online" : "offline" })),
            td(x.ip, "mono"), td(x.mac, "mono small"), td(x.vendor), td(x.hostname || "–"),
            td(x.open_ports.length ? x.open_ports.join(", ") : "–", "mono small"),
            td(fmtTime(x.first_seen), "small text-nowrap"), td(ago(x.last_seen), "small text-nowrap"))),
            "No devices yet. Run a scan.", 8);
        const statusCls = { completed: "text-bg-success", failed: "text-bg-danger", running: "text-bg-info" };
        setRows($("scans"), d.scans.map((s) => el("tr", {},
            td(s.id), td(fmtTime(s.started), "small text-nowrap"), td(s.trigger), td(s.target, "mono small"),
            tdNode(el("span", { cls: "badge " + (statusCls[s.status] || ""), text: s.status })),
            td(s.host_count ?? "–"), td(s.error || "", "small text-danger"))), "No scans yet.", 7);
    },

    async events() {
        const src = $("sourceFilter").value;
        const q = new URLSearchParams({ limit: 500 });
        if (src) q.set("source", src);
        if ($("unackedOnly").checked) q.set("unacked", "1");
        const d = await api("/api/events?" + q);
        setRows($("eventLog"), d.events.map((e) => {
            const detail = Object.entries(e.detail || {}).filter(([, v]) => v !== null && v !== "")
                .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(",") : (typeof v === "string" && v.length > 20 && k.includes("hash") ? short(v) : v)}`).join("  ");
            return eventRow(e, [td(detail, "small text-body-secondary path"),
                td(e.severity === "info" ? "" : (e.acknowledged ? "acknowledged" : "open"), "small")]);
        }), "No events match.", 6);
    },
};

// --------------------------------------------------------------- refreshing
let refreshTimer = null;
function refresh(delay = 250) {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => pages[PAGE]?.().catch((err) => console.error(err)), delay);
}

function connectLive() {
    const badge = $("liveBadge");
    const setBadge = (live) => {
        badge.className = "badge rounded-pill me-3 " + (live ? "text-bg-dark live" : "text-bg-secondary");
        badge.replaceChildren(icon("bi-circle-fill"), document.createTextNode(live ? " live" : " reconnecting"));
    };
    const es = new EventSource("/stream");
    es.onopen = () => { setBadge(true); refresh(0); };
    es.onerror = () => setBadge(false);
    es.addEventListener("security_event", (m) => {
        const e = JSON.parse(m.data);
        if (e.severity !== "info") toast(`${e.kind} (${e.source})`, e.subject, e.severity);
        refresh();
    });
    es.addEventListener("scan_started", () => refresh(0));
    es.addEventListener("scan_finished", (m) => {
        const s = JSON.parse(m.data);
        if (s.status === "failed") toast("Scan failed", s.error || "", "warning");
        refresh(0);
    });
    for (const kind of ["acknowledged", "integrity_status"]) es.addEventListener(kind, () => refresh());
}

// ----------------------------------------------------------------- actions
document.addEventListener("click", async (ev) => {
    const ack = ev.target.closest("[data-ack]");
    if (ack) {
        const source = ack.dataset.ack || undefined;
        const r = await api("/api/events/ack", "POST", source ? { source } : {});
        toast("Acknowledged", `${r.acknowledged} event(s) marked as seen`);
        refresh(0);
    }
});

if (PAGE === "integrity") {
    $("checkNow").onclick = async () => {
        const r = await api("/api/integrity/check", "POST");
        toast("Integrity check complete", r.changes ? `${r.changes} change(s) found` : "No changes");
        refresh(0);
    };
    if ($("simulate")) $("simulate").onclick = async () => {
        const r = await api("/api/integrity/simulate", "POST");
        toast("Simulated attack", `${r.action}: ${r.path.split(/[\\/]/).pop()}`, "warning");
        refresh(0);
    };
    if ($("restoreDemo")) $("restoreDemo").onclick = async () => {
        await api("/api/integrity/restore-demo", "POST");
        toast("Demo restored", "Sample files reset and trusted again");
        refresh(0);
    };
    if ($("rebaseline")) $("rebaseline").onclick = async () => {
        if (!confirm("Trust every watched file exactly as it is now? Open integrity alerts will be acknowledged.")) return;
        await api("/api/integrity/rebaseline", "POST");
        toast("Baseline updated", "Current file state accepted as trusted");
        refresh(0);
    };
}
if (PAGE === "network") {
    $("scanNow").onclick = async () => {
        const r = await api("/api/network/scan", "POST");
        if (!r.started) toast("Scan already running", "Wait for the current scan to finish", "warning");
        refresh(0);
    };
}
if (PAGE === "events") {
    $("sourceFilter").onchange = () => refresh(0);
    $("unackedOnly").onchange = () => refresh(0);
}

if (pages[PAGE]) {
    refresh(0);
    connectLive();
    setInterval(() => refresh(0), 30000); // safety net if the live stream drops silently
}
