import React, { useState, useEffect, useRef, useContext, useMemo, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const HISTORY_KEY = "sh_recon_history_v1";

const RISK_THEME = {
  CRITICAL: { ring: "#ef4444", pill: "bg-red-500/15 text-red-300 border-red-500/35", text: "text-red-400" },
  HIGH: { ring: "#f97316", pill: "bg-orange-500/15 text-orange-300 border-orange-500/35", text: "text-orange-400" },
  MEDIUM: { ring: "#f59e0b", pill: "bg-amber-500/15 text-amber-300 border-amber-500/35", text: "text-amber-400" },
  LOW: { ring: "#3b82f6", pill: "bg-blue-500/15 text-blue-300 border-blue-500/35", text: "text-blue-400" },
  CLEAN: { ring: "#10b981", pill: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35", text: "text-emerald-400" },
};

const GRADE_THEME = {
  A: { ring: "#10b981", pct: 95, pill: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35", text: "text-emerald-400" },
  B: { ring: "#22c55e", pct: 80, pill: "bg-green-500/15 text-green-300 border-green-500/35", text: "text-green-400" },
  C: { ring: "#f59e0b", pct: 62, pill: "bg-amber-500/15 text-amber-300 border-amber-500/35", text: "text-amber-400" },
  D: { ring: "#f97316", pct: 42, pill: "bg-orange-500/15 text-orange-300 border-orange-500/35", text: "text-orange-400" },
  F: { ring: "#ef4444", pct: 20, pill: "bg-red-500/15 text-red-300 border-red-500/35", text: "text-red-400" },
};

const PORT_SERVICES = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  143: "IMAP",
  443: "HTTPS",
  445: "SMB",
  465: "SMTPS",
  587: "SMTP",
  993: "IMAPS",
  995: "POP3S",
  1433: "MSSQL",
  3306: "MySQL",
  3389: "RDP",
  5432: "Postgres",
  6379: "Redis",
  8080: "HTTP-Alt",
  8443: "HTTPS-Alt",
  9200: "Elastic",
  27017: "MongoDB",
  31337: "Nping",
};

const SCAN_PHASES = {
  username: [
    "Initializing async HTTP pool & site fingerprints...",
    "Probing 126+ developer, social, security & media platforms...",
    "Validating JSON API responses & filtering false positives...",
    "Mining bios, avatars, emails & cross-platform pivots...",
  ],
  email: [
    "Querying DoH DNS records (MX, SPF, DMARC)...",
    "Checking Gravatar & OpenPGP public keyservers...",
    "Scanning XposedOrNot breach index & HudsonRock stealer logs...",
    "Correlating public GitHub accounts & calculating risk score...",
  ],
  domain: [
    "Resolving DoH DNS records & DNSSEC validation...",
    "Enumerating Certificate Transparency subdomains (crt.sh)...",
    "Querying RDAP registry & Shodan InternetDB ports / CVEs...",
    "Inspecting live TLS certificate & grading HTTP security headers...",
  ],
};

function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveHistoryItem(item) {
  try {
    const prev = loadHistory().filter(
      (x) => !(x.tab === item.tab && x.target.toLowerCase() === item.target.toLowerCase())
    );
    const next = [item, ...prev].slice(0, 12);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    return next;
  } catch {
    return [];
  }
}

const CircularGauge = ({ value, max = 100, label, sublabel, color = "#38bdf8", size = 92 }) => {
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const pct = Math.max(0, Math.min(1, value / max));
  const offset = circumference * (1 - pct);

  return (
    <div className="relative flex items-center justify-center shrink-0" style={{ width: size, height: size }}>
      <svg className="w-full h-full -rotate-90" viewBox="0 0 88 88">
        <circle cx="44" cy="44" r={radius} fill="none" stroke="rgba(148,163,184,0.16)" strokeWidth="7" />
        <circle
          cx="44"
          cy="44"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 700ms cubic-bezier(0.16, 1, 0.3, 1)" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center leading-none">
        <span className="font-display font-bold text-xl">{label}</span>
        {sublabel && <span className="text-[9px] font-mono uppercase tracking-wider opacity-70 mt-1">{sublabel}</span>}
      </div>
    </div>
  );
};

const ScanProgressCard = ({ mode, target, isDark }) => {
  const [phaseIdx, setPhaseIdx] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const phases = SCAN_PHASES[mode] || SCAN_PHASES.username;

  useEffect(() => {
    setPhaseIdx(0);
    setElapsed(0);
    const pTimer = setInterval(() => {
      setPhaseIdx((i) => (i + 1) % phases.length);
    }, 1500);
    const eTimer = setInterval(() => {
      setElapsed((e) => +(e + 0.1).toFixed(1));
    }, 100);
    return () => {
      clearInterval(pTimer);
      clearInterval(eTimer);
    };
  }, [mode, target, phases.length]);

  return (
    <div className={`sh-panel rounded-2xl p-5 space-y-3 border ${isDark ? "border-cyan-500/30" : "border-blue-300"}`}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 sh-pulse-dot shrink-0" />
          <span className="text-sm font-semibold truncate">
            Active Recon on <span className="font-mono text-cyan-400">{target}</span>
          </span>
        </div>
        <span className="font-mono text-xs px-2.5 py-0.5 rounded-md bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 shrink-0">
          {elapsed.toFixed(1)}s
        </span>
      </div>
      <div className="h-1.5 rounded-full sh-scan-bar" />
      <p className={`text-xs font-mono ${isDark ? "text-slate-400" : "text-slate-600"}`}>
        &gt; {phases[phaseIdx]}
      </p>
    </div>
  );
};

const ReconSuite = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const urlTab = searchParams.get("tab") || "username";
  const [activeTab, setActiveTab] = useState(
    ["username", "email", "domain"].includes(urlTab) ? urlTab : "username"
  );

  // Recent scan history
  const [recentScans, setRecentScans] = useState(() => loadHistory());
  const [copiedNotice, setCopiedNotice] = useState("");

  // Username Hunter state
  const [catalog, setCatalog] = useState(null);
  const [usernameInput, setUsernameInput] = useState("");
  const [selectedCategories, setSelectedCategories] = useState([]);
  const [showCatPicker, setShowCatPicker] = useState(false);
  const [hunterLoading, setHunterLoading] = useState(false);
  const [hunterError, setHunterError] = useState("");
  const [hunterResult, setHunterResult] = useState(null);
  const [resultCategoryFilter, setResultCategoryFilter] = useState("All");
  const [profileSearch, setProfileSearch] = useState("");
  const [profileSort, setProfileSort] = useState("confidence");
  const [viewMode, setViewMode] = useState("grid");

  // Email Intel state
  const [emailInput, setEmailInput] = useState("");
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailError, setEmailError] = useState("");
  const [emailResult, setEmailResult] = useState(null);

  // Domain Recon state
  const [domainInput, setDomainInput] = useState("");
  const [domainLoading, setDomainLoading] = useState(false);
  const [domainError, setDomainError] = useState("");
  const [domainResult, setDomainResult] = useState(null);
  const [subFilter, setSubFilter] = useState("");

  const lastAutoRunRef = useRef("");

  const flashCopy = (label) => {
    setCopiedNotice(label);
    setTimeout(() => setCopiedNotice(""), 2200);
  };

  const copyText = (text, label = "Copied to clipboard") => {
    navigator.clipboard?.writeText(text).then(() => flashCopy(label)).catch(() => {});
  };

  useEffect(() => {
    authFetch("/api/osint/username-sites")
      .then((r) => r.json())
      .then((data) => setCatalog(data))
      .catch(() => {});
  }, []);

  const switchTab = (tab) => {
    setActiveTab(tab);
    setSearchParams({ tab });
  };

  const toggleCategory = (cat) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const runUsernameHunt = useCallback(async (overrideUser) => {
    const target = (overrideUser ?? usernameInput).trim().replace(/^@/, "");
    if (!target) return;
    setUsernameInput(target);
    setHunterLoading(true);
    setHunterError("");
    setHunterResult(null);
    setResultCategoryFilter("All");
    setProfileSearch("");
    try {
      const res = await authFetch("/api/osint/username-hunt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: target,
          categories: selectedCategories.length ? selectedCategories : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setHunterError(data.error || "Username hunt failed");
      } else {
        setHunterResult(data.result);
        setRecentScans(
          saveHistoryItem({
            tab: "username",
            target,
            meta: `${data.result.total_found} found`,
            ts: Date.now(),
          })
        );
      }
    } catch {
      setHunterError("Unable to reach ShadowHorn backend API");
    } finally {
      setHunterLoading(false);
    }
  }, [usernameInput, selectedCategories]);

  const runEmailIntel = useCallback(async (overrideEmail) => {
    const target = (overrideEmail ?? emailInput).trim();
    if (!target) return;
    setEmailInput(target);
    setEmailLoading(true);
    setEmailError("");
    setEmailResult(null);
    try {
      const res = await authFetch("/api/osint/email-intel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: target }),
      });
      const data = await res.json();
      if (!res.ok) {
        setEmailError(data.error || "Email intelligence failed");
      } else {
        setEmailResult(data.result);
        setRecentScans(
          saveHistoryItem({
            tab: "email",
            target,
            meta: `${data.result.risk_level} (${data.result.risk_score})`,
            ts: Date.now(),
          })
        );
      }
    } catch {
      setEmailError("Unable to reach ShadowHorn backend API");
    } finally {
      setEmailLoading(false);
    }
  }, [emailInput]);

  const runDomainRecon = useCallback(async (overrideTarget) => {
    const target = (overrideTarget ?? domainInput).trim();
    if (!target) return;
    setDomainInput(target);
    setDomainLoading(true);
    setDomainError("");
    setDomainResult(null);
    setSubFilter("");
    try {
      const res = await authFetch("/api/osint/domain-recon", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target }),
      });
      const data = await res.json();
      if (!res.ok) {
        setDomainError(data.error || "Domain recon failed");
      } else {
        setDomainResult(data.result);
        setRecentScans(
          saveHistoryItem({
            tab: "domain",
            target: data.result.target || target,
            meta: `Grade ${data.result.summary?.http_security_grade || "N/A"} • ${data.result.summary?.open_ports?.length || 0} ports`,
            ts: Date.now(),
          })
        );
      }
    } catch {
      setDomainError("Unable to reach ShadowHorn backend API");
    } finally {
      setDomainLoading(false);
    }
  }, [domainInput]);

  // Sync URL query params (?tab=...&q=...) and auto-run target scans
  useEffect(() => {
    const t = searchParams.get("tab");
    const q = searchParams.get("q");
    const validTab = t && ["username", "email", "domain"].includes(t) ? t : activeTab;
    if (t && ["username", "email", "domain"].includes(t) && t !== activeTab) {
      setActiveTab(t);
    }
    if (q && q.trim()) {
      const key = `${validTab}::${q.trim()}`;
      if (lastAutoRunRef.current !== key) {
        lastAutoRunRef.current = key;
        if (validTab === "username") runUsernameHunt(q.trim());
        else if (validTab === "email") runEmailIntel(q.trim());
        else if (validTab === "domain") runDomainRecon(q.trim());
      }
    }
  }, [searchParams, activeTab, runUsernameHunt, runEmailIntel, runDomainRecon]);

  const filteredProfiles = useMemo(() => {
    const list = (hunterResult?.found_profiles || []).filter((p) => {
      if (resultCategoryFilter !== "All" && p.category !== resultCategoryFilter) return false;
      if (profileSearch.trim()) {
        const needle = profileSearch.trim().toLowerCase();
        const hay = `${p.site} ${p.category} ${p.url} ${p.metadata?.display_name || ""} ${p.metadata?.bio || ""}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
    const sorted = [...list];
    if (profileSort === "confidence") {
      sorted.sort((a, b) => {
        const av = a.verification === "json_api" ? 0 : 1;
        const bv = b.verification === "json_api" ? 0 : 1;
        if (av !== bv) return av - bv;
        return (a.latency_ms || 9999) - (b.latency_ms || 9999);
      });
    } else if (profileSort === "latency") {
      sorted.sort((a, b) => (a.latency_ms || 9999) - (b.latency_ms || 9999));
    } else if (profileSort === "az") {
      sorted.sort((a, b) => a.site.localeCompare(b.site));
    }
    return sorted;
  }, [hunterResult, resultCategoryFilter, profileSearch, profileSort]);

  const filteredSubdomains = useMemo(() => {
    const subs = domainResult?.subdomains?.subdomains || [];
    if (!subFilter.trim()) return subs;
    const f = subFilter.trim().toLowerCase();
    return subs.filter((s) => s.toLowerCase().includes(f));
  }, [domainResult, subFilter]);

  const downloadFile = (content, filename, mime = "application/json") => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const exportProfilesCSV = () => {
    if (!hunterResult?.found_profiles?.length) return;
    const esc = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const rows = [
      ["Site", "Category", "Verification", "URL", "Display Name", "Location", "Latency (ms)"].join(","),
      ...filteredProfiles.map((p) =>
        [
          esc(p.site),
          esc(p.category),
          esc(p.verification),
          esc(p.url),
          esc(p.metadata?.display_name || ""),
          esc(p.metadata?.location || ""),
          esc(p.latency_ms ?? ""),
        ].join(",")
      ),
    ];
    downloadFile(rows.join("\n"), `shadowhorn_profiles_${hunterResult.username}.csv`, "text/csv;charset=utf-8");
  };

  const inputClass = isDark
    ? "bg-[#060a16]/90 border-slate-700/80 text-slate-100 placeholder-slate-500 focus:border-cyan-400"
    : "bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400 focus:border-blue-500";

  const riskTheme = RISK_THEME[emailResult?.risk_level] || RISK_THEME.LOW;
  const gradeLetter = domainResult?.summary?.http_security_grade;
  const gradeTheme = GRADE_THEME[gradeLetter] || { ring: "#64748b", pct: 0, pill: "bg-slate-500/15 text-slate-300 border-slate-500/30", text: "text-slate-400" };

  return (
    <div className={`flex h-screen overflow-hidden ${isDark ? "sh-canvas text-slate-100" : "sh-canvas-light text-slate-900"}`}>
      <Sidebar />

      <div className="flex-1 flex flex-col p-6 overflow-auto min-h-0">
        <Topbar />

        {/* Toast notification */}
        {copiedNotice && (
          <div className="fixed bottom-6 right-6 z-50 px-4 py-2.5 rounded-xl bg-emerald-600 text-white text-xs font-semibold shadow-2xl flex items-center gap-2">
            <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <polyline points="20 6 9 17 4 12" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            {copiedNotice}
          </div>
        )}

        {/* Flagship Header */}
        <div className="flex flex-wrap items-end justify-between gap-4 mb-5">
          <div>
            <div className="flex items-center gap-2.5 mb-1">
              <span className={`px-2 py-0.5 rounded-md text-[10px] font-mono font-bold uppercase tracking-wider border ${isDark ? "bg-cyan-500/10 border-cyan-500/30 text-cyan-300" : "bg-blue-50 border-blue-200 text-blue-700"}`}>
                Active Reconnaissance
              </span>
              {catalog && (
                <span className={`text-[11px] font-mono ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                  {catalog.total_sites} Sites &bull; {catalog.api_backed_sites} API-Verified &bull; Zero API Keys
                </span>
              )}
            </div>
            <h1 className="font-display text-3xl font-bold tracking-tight bg-gradient-to-r from-white via-cyan-200 to-blue-400 bg-clip-text text-transparent dark:from-white dark:via-cyan-200 dark:to-blue-400">
              <span className={isDark ? "" : "text-slate-900 bg-none"}>Recon Suite</span>
            </h1>
            <p className={`text-sm mt-0.5 ${isDark ? "text-slate-400" : "text-slate-600"}`}>
              Real-time digital footprinting, email breach telemetry, and attack surface enumeration.
            </p>
          </div>

          {/* Segmented Engine Switcher */}
          <div
            className={`inline-flex p-1 rounded-2xl border ${
              isDark ? "bg-[#090f1f]/90 border-slate-800" : "bg-white border-slate-200 shadow-xs"
            }`}
          >
            {[
              {
                id: "username",
                label: "Username Hunter",
                sub: `${catalog?.total_sites || 126}+`,
                icon: (
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <path strokeLinecap="round" strokeLinejoin="round" d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2" />
                    <circle cx="12" cy="7" r="4" />
                  </svg>
                ),
              },
              {
                id: "email",
                label: "Email Intel",
                sub: "7 probes",
                icon: (
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <rect x="2" y="4" width="20" height="16" rx="2" />
                    <path strokeLinecap="round" strokeLinejoin="round" d="M22 6l-10 7L2 6" />
                  </svg>
                ),
              },
              {
                id: "domain",
                label: "Domain & Infra",
                sub: "CT + TLS",
                icon: (
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <circle cx="12" cy="12" r="10" />
                    <line x1="2" y1="12" x2="22" y2="12" />
                    <path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z" />
                  </svg>
                ),
              },
            ].map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => switchTab(tab.id)}
                  className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition cursor-pointer ${
                    active
                      ? "bg-gradient-to-r from-blue-600 to-cyan-500 text-white shadow-lg shadow-blue-600/25"
                      : isDark
                      ? "text-slate-400 hover:text-slate-100"
                      : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  {tab.icon}
                  <span>{tab.label}</span>
                  <span
                    className={`hidden sm:inline px-1.5 py-0.5 rounded font-mono text-[10px] ${
                      active
                        ? "bg-white/20 text-white"
                        : isDark
                        ? "bg-white/5 text-slate-500"
                        : "bg-slate-100 text-slate-500"
                    }`}
                  >
                    {tab.sub}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Recent Recon History Ribbon */}
        {recentScans.length > 0 && (
          <div className="flex items-center gap-2 mb-5 overflow-x-auto pb-1">
            <span className={`text-[11px] font-semibold uppercase tracking-wider shrink-0 ${isDark ? "text-slate-500" : "text-slate-400"}`}>
              Recent:
            </span>
            {recentScans.slice(0, 8).map((item) => (
              <button
                key={`${item.tab}-${item.target}`}
                onClick={() => {
                  switchTab(item.tab);
                  if (item.tab === "username") runUsernameHunt(item.target);
                  else if (item.tab === "email") runEmailIntel(item.target);
                  else runDomainRecon(item.target);
                }}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] shrink-0 transition cursor-pointer ${
                  isDark
                    ? "bg-[#0c1222]/80 border-slate-800 hover:border-cyan-500/40 text-slate-300"
                    : "bg-white border-slate-200 hover:border-blue-400 text-slate-700"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    item.tab === "username"
                      ? "bg-blue-400"
                      : item.tab === "email"
                      ? "bg-pink-400"
                      : "bg-purple-400"
                  }`}
                />
                <span className="font-mono font-medium">{item.target}</span>
                <span className="opacity-55 text-[10px]">{item.meta}</span>
              </button>
            ))}
            <button
              onClick={() => {
                localStorage.removeItem(HISTORY_KEY);
                setRecentScans([]);
              }}
              className={`text-[11px] px-2 py-1 rounded-lg shrink-0 cursor-pointer ${
                isDark ? "text-slate-500 hover:text-slate-300" : "text-slate-400 hover:text-slate-700"
              }`}
            >
              Clear
            </button>
          </div>
        )}

        {/* ===================== TAB 1: USERNAME HUNTER ===================== */}
        {activeTab === "username" && (
          <div className="space-y-5 max-w-7xl">
            {/* Hero Input Panel */}
            <div className="sh-panel rounded-2xl p-5">
              <div className="flex flex-wrap gap-3 items-center">
                <div className="relative flex-1 min-w-[260px]">
                  <span className="absolute left-3.5 top-1/2 -translate-y-1/2 font-mono text-sm text-cyan-400">@</span>
                  <input
                    type="text"
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && runUsernameHunt()}
                    placeholder="Enter username or handle (e.g. torvalds, gvanrossum)..."
                    className={`w-full pl-8 pr-4 py-3 rounded-xl border text-sm font-mono focus:outline-none transition ${inputClass}`}
                  />
                </div>
                <button
                  onClick={() => runUsernameHunt()}
                  disabled={hunterLoading || !usernameInput.trim()}
                  className="px-6 py-3 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold text-sm disabled:opacity-45 transition shadow-lg shadow-blue-600/20 cursor-pointer flex items-center gap-2"
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                    <circle cx="11" cy="11" r="7" />
                    <path strokeLinecap="round" d="M21 21l-4.35-4.35" />
                  </svg>
                  {hunterLoading ? "Hunting..." : "Launch Hunt"}
                </button>
              </div>

              {/* Quick sample chips + category picker toggle */}
              <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={isDark ? "text-slate-500" : "text-slate-500"}>Try sample:</span>
                  {["torvalds", "gvanrossum", "furious-05"].map((sample) => (
                    <button
                      key={sample}
                      onClick={() => runUsernameHunt(sample)}
                      disabled={hunterLoading}
                      className={`px-2.5 py-0.5 rounded-md font-mono text-[11px] border transition cursor-pointer ${
                        isDark
                          ? "bg-white/[0.04] border-slate-700/70 text-slate-300 hover:border-cyan-400/50 hover:text-cyan-300"
                          : "bg-slate-100 border-slate-200 text-slate-700 hover:border-blue-400"
                      }`}
                    >
                      @{sample}
                    </button>
                  ))}
                </div>

                {catalog?.categories && (
                  <button
                    onClick={() => setShowCatPicker(!showCatPicker)}
                    className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-medium cursor-pointer transition ${
                      selectedCategories.length > 0
                        ? "bg-cyan-500/15 border-cyan-500/40 text-cyan-300"
                        : isDark
                        ? "bg-white/[0.03] border-slate-700/70 text-slate-300 hover:bg-white/[0.07]"
                        : "bg-slate-50 border-slate-200 text-slate-600"
                    }`}
                  >
                    <span>
                      Scope: {selectedCategories.length ? `${selectedCategories.length} Categories` : `All ${catalog.total_sites} Sites`}
                    </span>
                    <svg className={`w-3.5 h-3.5 transition-transform ${showCatPicker ? "rotate-180" : ""}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path strokeLinecap="round" strokeLinejoin="round" d="M19 9l-7 7-7-7" />
                    </svg>
                  </button>
                )}
              </div>

              {showCatPicker && catalog?.categories && (
                <div className={`mt-3 pt-3 border-t flex flex-wrap gap-1.5 ${isDark ? "border-slate-800" : "border-slate-200"}`}>
                  <button
                    onClick={() => setSelectedCategories([])}
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition cursor-pointer ${
                      selectedCategories.length === 0
                        ? "bg-blue-600 text-white"
                        : isDark ? "bg-white/5 text-slate-400 hover:bg-white/10" : "bg-slate-100 text-slate-600"
                    }`}
                  >
                    All ({catalog.total_sites})
                  </button>
                  {Object.entries(catalog.categories).map(([cat, count]) => {
                    const active = selectedCategories.includes(cat);
                    return (
                      <button
                        key={cat}
                        onClick={() => toggleCategory(cat)}
                        className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition cursor-pointer ${
                          active
                            ? "bg-cyan-600 text-white"
                            : isDark ? "bg-white/5 text-slate-300 hover:bg-white/10" : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                        }`}
                      >
                        {cat} ({count})
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {hunterLoading && <ScanProgressCard mode="username" target={`@${usernameInput}`} isDark={isDark} />}

            {hunterError && (
              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-sm">{hunterError}</div>
            )}

            {hunterResult && (
              <div className="space-y-5">
                {/* Executive KPI Strip */}
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="sh-panel rounded-2xl p-4">
                    <p className={`text-[11px] uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                      Accounts Found
                    </p>
                    <p className="font-display text-3xl font-bold text-cyan-400 mt-1">
                      {hunterResult.total_found}
                      <span className="text-sm font-mono font-normal text-slate-500 ml-1">/ {hunterResult.total_checked}</span>
                    </p>
                  </div>
                  <div className="sh-panel rounded-2xl p-4">
                    <p className={`text-[11px] uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                      High Confidence
                    </p>
                    <p className="font-display text-3xl font-bold text-emerald-400 mt-1">
                      {hunterResult.high_confidence_found}
                    </p>
                  </div>
                  <div className="sh-panel rounded-2xl p-4">
                    <p className={`text-[11px] uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                      Scan Velocity
                    </p>
                    <p className="font-display text-3xl font-bold text-blue-400 mt-1">
                      {hunterResult.elapsed_seconds}s
                    </p>
                  </div>
                  <div className="sh-panel rounded-2xl p-4 flex flex-col justify-between">
                    <p className={`text-[11px] uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                      Export &amp; Actions
                    </p>
                    <div className="flex flex-wrap gap-1.5 mt-2">
                      <button
                        onClick={() => copyText(filteredProfiles.map((p) => p.url).join("\n"), `Copied ${filteredProfiles.length} URLs`)}
                        className={`px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition cursor-pointer ${
                          isDark ? "bg-white/5 border-slate-700 hover:border-cyan-400/50 text-slate-200" : "bg-slate-100 border-slate-300 text-slate-700"
                        }`}
                      >
                        Copy URLs
                      </button>
                      <button
                        onClick={exportProfilesCSV}
                        className={`px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition cursor-pointer ${
                          isDark ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/20" : "bg-emerald-50 border-emerald-200 text-emerald-700"
                        }`}
                      >
                        CSV
                      </button>
                      <button
                        onClick={() => downloadFile(JSON.stringify(hunterResult, null, 2), `shadowhorn_username_${hunterResult.username}.json`)}
                        className={`px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition cursor-pointer ${
                          isDark ? "bg-blue-500/10 border-blue-500/30 text-blue-300 hover:bg-blue-500/20" : "bg-blue-50 border-blue-200 text-blue-700"
                        }`}
                      >
                        JSON
                      </button>
                    </div>
                  </div>
                </div>

                {/* Clickable Mined Pivots */}
                {((hunterResult.pivots?.emails?.length || 0) > 0 ||
                  (hunterResult.pivots?.websites?.length || 0) > 0 ||
                  (hunterResult.pivots?.locations?.length || 0) > 0) && (
                  <div className="sh-panel rounded-2xl p-4 space-y-2.5">
                    <div className="flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-purple-400" />
                      <p className="text-xs font-semibold uppercase tracking-wider text-purple-300">
                        Mined Intelligence Pivots — Click to Investigate
                      </p>
                    </div>
                    <div className="flex flex-wrap gap-2 text-xs">
                      {(hunterResult.pivots?.emails || []).map((em) => (
                        <button
                          key={em}
                          onClick={() => {
                            switchTab("email");
                            runEmailIntel(em);
                          }}
                          className="px-3 py-1 rounded-lg bg-pink-500/15 text-pink-300 border border-pink-500/30 hover:bg-pink-500/25 font-mono transition cursor-pointer"
                        >
                          Email: {em} &rarr;
                        </button>
                      ))}
                      {(hunterResult.pivots?.websites || []).map((ws) => (
                        <button
                          key={ws}
                          onClick={() => {
                            switchTab("domain");
                            runDomainRecon(ws);
                          }}
                          className="px-3 py-1 rounded-lg bg-purple-500/15 text-purple-300 border border-purple-500/30 hover:bg-purple-500/25 font-mono transition cursor-pointer"
                        >
                          Web: {ws.replace(/^https?:\/\//, "").slice(0, 38)} &rarr;
                        </button>
                      ))}
                      {(hunterResult.pivots?.locations || []).map((loc) => (
                        <span
                          key={loc}
                          className="px-3 py-1 rounded-lg bg-teal-500/15 text-teal-300 border border-teal-500/30"
                        >
                          Location: {loc}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Results Explorer */}
                <div className="sh-panel rounded-2xl p-5 space-y-4">
                  {/* Toolbar */}
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="font-display font-bold text-lg">
                        Discovered Profiles{" "}
                        <span className="font-mono text-sm font-normal text-cyan-400">({filteredProfiles.length})</span>
                      </h3>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="text"
                        value={profileSearch}
                        onChange={(e) => setProfileSearch(e.target.value)}
                        placeholder="Filter platforms, bio..."
                        className={`px-3 py-1.5 rounded-lg border text-xs w-48 focus:outline-none ${inputClass}`}
                      />

                      <select
                        value={profileSort}
                        onChange={(e) => setProfileSort(e.target.value)}
                        className={`px-2.5 py-1.5 rounded-lg border text-xs focus:outline-none cursor-pointer ${inputClass}`}
                      >
                        <option value="confidence">API Verified First</option>
                        <option value="latency">Fastest Response</option>
                        <option value="az">Alphabetical (A–Z)</option>
                      </select>

                      <div className={`inline-flex rounded-lg border p-0.5 ${isDark ? "border-slate-700 bg-black/30" : "border-slate-200 bg-slate-100"}`}>
                        {["grid", "table"].map((m) => (
                          <button
                            key={m}
                            onClick={() => setViewMode(m)}
                            className={`px-2.5 py-1 rounded-md text-[11px] font-semibold capitalize cursor-pointer transition ${
                              viewMode === m
                                ? "bg-blue-600 text-white"
                                : isDark ? "text-slate-400 hover:text-white" : "text-slate-600"
                            }`}
                          >
                            {m}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>

                  {/* Category Filter Pills */}
                  <div className="flex flex-wrap gap-1.5">
                    {["All", ...Object.keys(hunterResult.categories_breakdown || {})].map((cat) => (
                      <button
                        key={cat}
                        onClick={() => setResultCategoryFilter(cat)}
                        className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition cursor-pointer ${
                          resultCategoryFilter === cat
                            ? "bg-blue-600 text-white shadow-sm"
                            : isDark
                            ? "bg-white/[0.04] text-slate-300 hover:bg-white/[0.09] border border-slate-800"
                            : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                        }`}
                      >
                        {cat}
                        {cat !== "All" ? ` (${hunterResult.categories_breakdown[cat]})` : ""}
                      </button>
                    ))}
                  </div>

                  {filteredProfiles.length === 0 ? (
                    <div className={`text-center py-10 text-sm ${isDark ? "text-slate-500" : "text-slate-500"}`}>
                      No profiles match the current filter.
                    </div>
                  ) : viewMode === "grid" ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                      {filteredProfiles.map((p) => {
                        const meta = p.metadata || {};
                        const initials = (p.site || "?").slice(0, 2).toUpperCase();
                        return (
                          <a
                            key={`${p.site}-${p.url}`}
                            href={p.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="sh-subcard rounded-xl p-4 flex flex-col justify-between gap-2.5 group"
                          >
                            <div>
                              <div className="flex items-start justify-between gap-2 mb-2">
                                <div className="flex items-center gap-2.5 min-w-0">
                                  {meta.avatar_url ? (
                                    <img
                                      src={meta.avatar_url}
                                      alt=""
                                      className="w-8 h-8 rounded-lg object-cover shrink-0 ring-1 ring-white/10 bg-slate-800"
                                      onError={(e) => {
                                        e.currentTarget.style.display = "none";
                                      }}
                                    />
                                  ) : (
                                    <div
                                      className={`w-8 h-8 rounded-lg shrink-0 flex items-center justify-center font-mono font-bold text-[11px] ${
                                        isDark
                                          ? "bg-gradient-to-br from-blue-500/20 to-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/25"
                                          : "bg-blue-50 text-blue-700 ring-1 ring-blue-200"
                                      }`}
                                    >
                                      {initials}
                                    </div>
                                  )}
                                  <div className="min-w-0">
                                    <div className="font-semibold text-sm truncate group-hover:text-cyan-400 transition">
                                      {p.site}
                                    </div>
                                    {meta.display_name && (
                                      <div className={`text-[11px] truncate ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                                        {meta.display_name}
                                      </div>
                                    )}
                                  </div>
                                </div>
                                <div className="flex items-center gap-1 shrink-0">
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border ${
                                      p.verification === "json_api"
                                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                                        : "bg-blue-500/15 text-blue-300 border-blue-500/30"
                                    }`}
                                  >
                                    {p.verification === "json_api" ? "API" : "META"}
                                  </span>
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[9px] font-medium ${
                                      isDark ? "bg-white/[0.06] text-slate-300" : "bg-slate-200 text-slate-700"
                                    }`}
                                  >
                                    {p.category}
                                  </span>
                                </div>
                              </div>

                              {meta.bio && (
                                <p className={`text-xs line-clamp-2 leading-relaxed ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                                  {meta.bio}
                                </p>
                              )}

                              {(meta.followers != null || meta.public_repos != null || meta.karma != null || meta.location) && (
                                <div className="flex flex-wrap gap-1.5 mt-2">
                                  {meta.followers != null && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-white/[0.05] text-slate-300">
                                      {Number(meta.followers).toLocaleString()} followers
                                    </span>
                                  )}
                                  {meta.public_repos != null && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-white/[0.05] text-slate-300">
                                      {meta.public_repos} repos
                                    </span>
                                  )}
                                  {meta.karma != null && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-white/[0.05] text-slate-300">
                                      {Number(meta.karma).toLocaleString()} karma
                                    </span>
                                  )}
                                  {meta.location && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-teal-500/10 text-teal-300 truncate max-w-[140px]">
                                      {meta.location}
                                    </span>
                                  )}
                                </div>
                              )}
                            </div>

                            <div className={`flex items-center justify-between gap-2 pt-2 border-t text-[11px] ${isDark ? "border-white/[0.06]" : "border-slate-200/80"}`}>
                              <span className="font-mono text-cyan-400 truncate">{p.url.replace(/^https?:\/\//, "")}</span>
                              <span className="font-mono text-slate-500 shrink-0">{p.latency_ms}ms</span>
                            </div>
                          </a>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-xs text-left">
                        <thead>
                          <tr className={`border-b uppercase tracking-wider text-[10px] ${isDark ? "border-slate-800 text-slate-500" : "border-slate-200 text-slate-500"}`}>
                            <th className="py-2.5 pr-4">Platform</th>
                            <th className="py-2.5 pr-4">Verify</th>
                            <th className="py-2.5 pr-4">Category</th>
                            <th className="py-2.5 pr-4">Profile Details</th>
                            <th className="py-2.5 pr-4">URL</th>
                            <th className="py-2.5 text-right">Latency</th>
                          </tr>
                        </thead>
                        <tbody className={`divide-y ${isDark ? "divide-slate-800/70" : "divide-slate-100"}`}>
                          {filteredProfiles.map((p) => (
                            <tr key={`${p.site}-${p.url}`} className={isDark ? "hover:bg-white/[0.03]" : "hover:bg-slate-50"}>
                              <td className="py-2.5 pr-4 font-semibold whitespace-nowrap">{p.site}</td>
                              <td className="py-2.5 pr-4">
                                <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${p.verification === "json_api" ? "bg-emerald-500/15 text-emerald-300" : "bg-blue-500/15 text-blue-300"}`}>
                                  {p.verification === "json_api" ? "API" : "META"}
                                </span>
                              </td>
                              <td className="py-2.5 pr-4 text-slate-400 whitespace-nowrap">{p.category}</td>
                              <td className="py-2.5 pr-4 max-w-xs truncate text-slate-300">
                                {p.metadata?.display_name || p.metadata?.bio || "—"}
                              </td>
                              <td className="py-2.5 pr-4 max-w-xs truncate">
                                <a href={p.url} target="_blank" rel="noopener noreferrer" className="font-mono text-cyan-400 hover:underline">
                                  {p.url}
                                </a>
                              </td>
                              <td className="py-2.5 text-right font-mono text-slate-500 whitespace-nowrap">{p.latency_ms}ms</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ===================== TAB 2: EMAIL INTELLIGENCE ===================== */}
        {activeTab === "email" && (
          <div className="space-y-5 max-w-7xl">
            <div className="sh-panel rounded-2xl p-5">
              <div className="flex flex-wrap gap-3 items-center">
                <input
                  type="email"
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runEmailIntel()}
                  placeholder="Enter target email address (e.g. torvalds@linux-foundation.org)..."
                  className={`flex-1 min-w-[260px] px-4 py-3 rounded-xl border text-sm font-mono focus:outline-none transition ${inputClass}`}
                />
                <button
                  onClick={() => runEmailIntel()}
                  disabled={emailLoading || !emailInput.trim()}
                  className="px-6 py-3 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold text-sm disabled:opacity-45 transition shadow-lg shadow-blue-600/20 cursor-pointer"
                >
                  {emailLoading ? "Probing..." : "Analyze Email"}
                </button>
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={isDark ? "text-slate-500" : "text-slate-500"}>Try sample:</span>
                  {["torvalds@linux-foundation.org", "security@github.com"].map((sample) => (
                    <button
                      key={sample}
                      onClick={() => runEmailIntel(sample)}
                      disabled={emailLoading}
                      className={`px-2.5 py-0.5 rounded-md font-mono text-[11px] border transition cursor-pointer ${
                        isDark
                          ? "bg-white/[0.04] border-slate-700/70 text-slate-300 hover:border-pink-400/50 hover:text-pink-300"
                          : "bg-slate-100 border-slate-200 text-slate-700 hover:border-blue-400"
                      }`}
                    >
                      {sample}
                    </button>
                  ))}
                </div>
                <span className={`text-[11px] ${isDark ? "text-slate-500" : "text-slate-500"}`}>
                  MX/SPF/DMARC &bull; Gravatar &bull; OpenPGP &bull; XposedOrNot &bull; HudsonRock &bull; GitHub
                </span>
              </div>
            </div>

            {emailLoading && <ScanProgressCard mode="email" target={emailInput} isDark={isDark} />}

            {emailError && (
              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-sm">{emailError}</div>
            )}

            {emailResult && (
              <div className="space-y-5">
                {/* Executive Risk Banner */}
                <div className="sh-panel rounded-2xl p-5 flex flex-wrap items-center justify-between gap-5">
                  <div className="flex items-center gap-5 min-w-0">
                    <CircularGauge
                      value={emailResult.risk_score ?? 0}
                      max={100}
                      label={emailResult.risk_score ?? 0}
                      sublabel={emailResult.risk_level || "LOW"}
                      color={riskTheme.ring}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="font-mono text-xl font-bold truncate">{emailResult.email}</h3>
                        <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${riskTheme.pill}`}>
                          {emailResult.risk_level}
                        </span>
                      </div>
                      <p className={`text-xs mt-1.5 ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                        Domain Class: <strong className={isDark ? "text-slate-200" : "text-slate-900"}>{emailResult.domain_info?.domain_type}</strong> &bull;{" "}
                        Mail Host: <strong className={isDark ? "text-slate-200" : "text-slate-900"}>{emailResult.dns_security?.mail_provider}</strong> &bull;{" "}
                        Completed in <span className="font-mono">{emailResult.elapsed_seconds}s</span>
                      </p>
                      <div className="flex flex-wrap gap-2 mt-2.5">
                        <button
                          onClick={() => {
                            switchTab("domain");
                            runDomainRecon(emailResult.domain_info?.domain);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-purple-500/15 border border-purple-500/30 text-purple-300 hover:bg-purple-500/25 text-xs font-medium cursor-pointer transition"
                        >
                          Recon {emailResult.domain_info?.domain} &rarr;
                        </button>
                        <button
                          onClick={() => downloadFile(JSON.stringify(emailResult, null, 2), `shadowhorn_email_${emailResult.email}.json`)}
                          className={`px-2.5 py-1 rounded-lg border text-xs font-semibold cursor-pointer transition ${
                            isDark ? "bg-white/5 border-slate-700 hover:bg-white/10" : "bg-slate-100 border-slate-300"
                          }`}
                        >
                          Export JSON
                        </button>
                      </div>
                    </div>
                  </div>
                </div>

                {/* 6 Telemetry Cards */}
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-sm">
                  {/* 1. DNS Security */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <h4 className="font-display font-bold text-sm">DNS &amp; Mail Security</h4>
                      <span className="text-[11px] font-mono text-cyan-400">{emailResult.dns_security?.mail_provider}</span>
                    </div>
                    <div className="space-y-2 text-xs">
                      {[
                        { label: "MX Record", ok: emailResult.dns_security?.has_mx, val: emailResult.dns_security?.has_mx ? "Configured" : "Missing" },
                        { label: "SPF Policy", ok: emailResult.dns_security?.has_spf, val: emailResult.dns_security?.has_spf ? "Present" : "Missing" },
                        {
                          label: "DMARC Policy",
                          ok: ["reject", "quarantine"].includes(emailResult.dns_security?.dmarc_policy),
                          val: emailResult.dns_security?.dmarc_policy || "None",
                        },
                      ].map((row) => (
                        <div key={row.label} className={`flex items-center justify-between px-3 py-2 rounded-lg ${isDark ? "bg-black/30" : "bg-slate-50"}`}>
                          <span className={isDark ? "text-slate-400" : "text-slate-600"}>{row.label}</span>
                          <span className={`font-mono font-semibold ${row.ok ? "text-emerald-400" : "text-amber-400"}`}>
                            {row.ok ? "✓ " : "! "}{row.val}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* 2. Gravatar */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <h4 className="font-display font-bold text-sm">Gravatar Identity</h4>
                    {emailResult.gravatar?.found ? (
                      <div className="flex items-start gap-3.5">
                        {emailResult.gravatar.avatar_url && (
                          <img src={emailResult.gravatar.avatar_url} alt="" className="w-14 h-14 rounded-xl object-cover ring-2 ring-cyan-500/30 shrink-0" />
                        )}
                        <div className="text-xs space-y-1 min-w-0">
                          <p className="font-semibold text-sm">{emailResult.gravatar.display_name || "Profile Found"}</p>
                          {emailResult.gravatar.location && <p className="text-slate-400">{emailResult.gravatar.location}</p>}
                          {emailResult.gravatar.about && <p className="text-slate-400 line-clamp-2">{emailResult.gravatar.about}</p>}
                          {emailResult.gravatar.profile_url && (
                            <a href={emailResult.gravatar.profile_url} target="_blank" rel="noreferrer" className="text-cyan-400 hover:underline inline-block pt-1">
                              Open Public Profile &rarr;
                            </a>
                          )}
                        </div>
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">No Gravatar profile associated with this email hash.</p>
                    )}
                  </div>

                  {/* 3. OpenPGP */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <h4 className="font-display font-bold text-sm">OpenPGP Keyservers</h4>
                    {emailResult.pgp?.found ? (
                      <div className="text-xs space-y-2">
                        <p className="text-emerald-400 font-semibold">
                          {emailResult.pgp.keys?.length || 1} public key(s) discovered
                        </p>
                        {(emailResult.pgp.uids || []).slice(0, 4).map((uid) => (
                          <p key={uid} className={`font-mono text-[11px] px-2.5 py-1.5 rounded-lg truncate ${isDark ? "bg-black/30 text-slate-300" : "bg-slate-50 text-slate-700"}`}>
                            {uid}
                          </p>
                        ))}
                        {emailResult.pgp.alternate_emails?.length > 0 && (
                          <div className="flex flex-wrap gap-1.5 pt-1">
                            {emailResult.pgp.alternate_emails.map((alt) => (
                              <button
                                key={alt}
                                onClick={() => runEmailIntel(alt)}
                                className="px-2 py-1 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-300 hover:bg-amber-500/25 font-mono text-[11px] cursor-pointer transition"
                              >
                                Alt: {alt} &rarr;
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">No public PGP keys indexed on OpenPGP / Ubuntu keyservers.</p>
                    )}
                  </div>

                  {/* 4. Breaches */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <h4 className="font-display font-bold text-sm">Breach Exposure</h4>
                      <span className="text-[10px] font-mono text-slate-500">XposedOrNot</span>
                    </div>
                    <p className={`text-sm font-bold ${(emailResult.breaches?.breach_count || 0) > 0 ? "text-red-400" : "text-emerald-400"}`}>
                      {emailResult.breaches?.breach_count || 0} known breach(es)
                    </p>
                    {emailResult.breaches?.breaches?.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5 text-xs max-h-36 overflow-y-auto">
                        {emailResult.breaches.breaches.slice(0, 16).map((b, idx) => (
                          <span key={idx} className="px-2 py-0.5 rounded-md bg-red-500/15 text-red-300 border border-red-500/30 font-mono text-[11px]">
                            {b.name || b}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">Email not found in public breach disclosures.</p>
                    )}
                  </div>

                  {/* 5. HudsonRock */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <h4 className="font-display font-bold text-sm">Info-Stealer Logs</h4>
                      <span className="text-[10px] font-mono text-slate-500">HudsonRock</span>
                    </div>
                    {emailResult.hudsonrock?.compromised ? (
                      <div className="p-3 rounded-xl bg-red-500/15 border border-red-500/35 text-xs text-red-200 space-y-1">
                        <p className="font-bold text-red-400">
                          COMPROMISED — {emailResult.hudsonrock.stealers_count} stealer infection(s)
                        </p>
                        <p>
                          User services: <strong>{emailResult.hudsonrock.total_user_services || 0}</strong> &bull; Corporate:{" "}
                          <strong>{emailResult.hudsonrock.total_corporate_services || 0}</strong>
                        </p>
                      </div>
                    ) : (
                      <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-300">
                        ✓ No info-stealer credential logs detected.
                      </div>
                    )}
                  </div>

                  {/* 6. GitHub Pivot */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <h4 className="font-display font-bold text-sm">GitHub Account Pivot</h4>
                    {emailResult.github?.found ? (
                      <div className="space-y-2">
                        {emailResult.github.accounts.map((acc) => (
                          <div
                            key={acc.username}
                            className={`flex items-center justify-between p-2.5 rounded-xl text-xs ${isDark ? "bg-black/30" : "bg-slate-50"}`}
                          >
                            <a href={acc.url} target="_blank" rel="noreferrer" className="text-cyan-400 font-mono font-semibold hover:underline">
                              @{acc.username}
                            </a>
                            <button
                              onClick={() => {
                                switchTab("username");
                                runUsernameHunt(acc.username);
                              }}
                              className="px-2.5 py-1 rounded-lg bg-blue-600/25 border border-blue-500/35 text-blue-300 hover:bg-blue-600/40 font-semibold cursor-pointer transition"
                            >
                              Hunt 126+ Sites &rarr;
                            </button>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">No matching public GitHub account found.</p>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ===================== TAB 3: DOMAIN & INFRA RECON ===================== */}
        {activeTab === "domain" && (
          <div className="space-y-5 max-w-7xl">
            <div className="sh-panel rounded-2xl p-5">
              <div className="flex flex-wrap gap-3 items-center">
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runDomainRecon()}
                  placeholder="Enter domain, URL, or public IP (e.g. scanme.nmap.org, github.com)..."
                  className={`flex-1 min-w-[260px] px-4 py-3 rounded-xl border text-sm font-mono focus:outline-none transition ${inputClass}`}
                />
                <button
                  onClick={() => runDomainRecon()}
                  disabled={domainLoading || !domainInput.trim()}
                  className="px-6 py-3 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold text-sm disabled:opacity-45 transition shadow-lg shadow-blue-600/20 cursor-pointer"
                >
                  {domainLoading ? "Scanning..." : "Scan Infrastructure"}
                </button>
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={isDark ? "text-slate-500" : "text-slate-500"}>Try sample:</span>
                  {["scanme.nmap.org", "github.com", "cloudflare.com"].map((sample) => (
                    <button
                      key={sample}
                      onClick={() => runDomainRecon(sample)}
                      disabled={domainLoading}
                      className={`px-2.5 py-0.5 rounded-md font-mono text-[11px] border transition cursor-pointer ${
                        isDark
                          ? "bg-white/[0.04] border-slate-700/70 text-slate-300 hover:border-purple-400/50 hover:text-purple-300"
                          : "bg-slate-100 border-slate-200 text-slate-700 hover:border-blue-400"
                      }`}
                    >
                      {sample}
                    </button>
                  ))}
                </div>
                <span className={`text-[11px] ${isDark ? "text-slate-500" : "text-slate-500"}`}>
                  DoH DNS &bull; crt.sh Subdomains &bull; RDAP &bull; Shodan InternetDB &bull; TLS &bull; HTTP Headers
                </span>
              </div>
            </div>

            {domainLoading && <ScanProgressCard mode="domain" target={domainInput} isDark={isDark} />}

            {domainError && (
              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-sm">{domainError}</div>
            )}

            {domainResult && (
              <div className="space-y-5">
                {/* Attack Surface Executive Banner */}
                <div className="sh-panel rounded-2xl p-5 flex flex-wrap items-center justify-between gap-5">
                  <div className="flex items-center gap-5 min-w-0">
                    <CircularGauge
                      value={gradeTheme.pct}
                      max={100}
                      label={gradeLetter || "—"}
                      sublabel="HEADERS"
                      color={gradeTheme.ring}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="font-mono text-xl font-bold truncate">{domainResult.target}</h3>
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold border ${
                            domainResult.summary?.dnssec
                              ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                              : "bg-slate-500/15 text-slate-400 border-slate-600/40"
                          }`}
                        >
                          DNSSEC: {domainResult.summary?.dnssec ? "SIGNED" : "UNSIGNED"}
                        </span>
                      </div>
                      <p className={`text-xs mt-1 font-mono ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                        IPs: {(domainResult.summary?.resolved_ips || []).slice(0, 4).join(", ") || "None"} &bull;{" "}
                        {domainResult.elapsed_seconds}s
                      </p>
                      <div className="flex flex-wrap gap-2 mt-2.5">
                        {(domainResult.summary?.resolved_ips || []).slice(0, 2).map((ip) => (
                          <button
                            key={ip}
                            onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(ip)}`)}
                            className="px-2.5 py-1 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/25 font-mono text-[11px] cursor-pointer transition"
                          >
                            CTI Lookup {ip} &rarr;
                          </button>
                        ))}
                        <button
                          onClick={() => downloadFile(JSON.stringify(domainResult, null, 2), `shadowhorn_recon_${domainResult.target}.json`)}
                          className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold cursor-pointer transition ${
                            isDark ? "bg-white/5 border-slate-700 hover:bg-white/10" : "bg-slate-100 border-slate-300"
                          }`}
                        >
                          Export JSON
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Quick Attack Surface Counters */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 shrink-0">
                    {[
                      { label: "Open Ports", val: domainResult.summary?.open_ports?.length || 0, tone: "text-blue-400" },
                      { label: "Known CVEs", val: domainResult.summary?.cves?.length || 0, tone: (domainResult.summary?.cves?.length || 0) > 0 ? "text-red-400" : "text-emerald-400" },
                      { label: "Subdomains", val: domainResult.summary?.subdomains_count || 0, tone: "text-purple-400" },
                      { label: "TLS Days", val: domainResult.tls?.days_remaining ?? "—", tone: (domainResult.tls?.days_remaining ?? 99) < 14 ? "text-amber-400" : "text-emerald-400" },
                    ].map((stat) => (
                      <div key={stat.label} className={`px-3.5 py-2.5 rounded-xl border text-center ${isDark ? "bg-black/30 border-slate-800" : "bg-slate-50 border-slate-200"}`}>
                        <div className={`font-display text-xl font-bold ${stat.tone}`}>{stat.val}</div>
                        <div className="text-[10px] uppercase tracking-wider text-slate-500">{stat.label}</div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Infrastructure Grid */}
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
                  {/* 1. Open Ports, CPEs & CVEs */}
                  <div className="sh-panel rounded-2xl p-5 space-y-3">
                    <div className="flex items-center justify-between">
                      <h4 className="font-display font-bold text-sm">Exposed Services &amp; CVEs</h4>
                      <span className="text-[10px] font-mono text-slate-500">InternetDB</span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(domainResult.summary?.open_ports || []).length > 0 ? (
                        domainResult.summary.open_ports.map((p) => (
                          <span
                            key={p}
                            className="px-2 py-1 rounded-lg font-mono bg-blue-500/15 text-blue-300 border border-blue-500/30 text-[11px]"
                          >
                            {p}{PORT_SERVICES[p] ? ` ${PORT_SERVICES[p]}` : ""}
                          </span>
                        ))
                      ) : (
                        <span className="text-slate-400">No exposed ports indexed in InternetDB.</span>
                      )}
                    </div>

                    {(domainResult.summary?.cpes || []).length > 0 && (
                      <div className={`pt-2 border-t space-y-1 font-mono text-[11px] ${isDark ? "border-slate-800 text-slate-400" : "border-slate-200 text-slate-600"}`}>
                        <p className="text-[10px] uppercase tracking-wider text-slate-500 font-sans font-semibold">Detected Software (CPE)</p>
                        {domainResult.summary.cpes.slice(0, 5).map((cpe) => (
                          <p key={cpe} className="truncate">{cpe}</p>
                        ))}
                      </div>
                    )}

                    {(domainResult.summary?.cves || []).length > 0 && (
                      <div className={`pt-2 border-t space-y-1.5 ${isDark ? "border-slate-800" : "border-slate-200"}`}>
                        <p className="text-[10px] uppercase tracking-wider text-red-400 font-semibold">
                          Associated CVEs (Click for NVD / KEV / EPSS)
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {domainResult.summary.cves.slice(0, 14).map((cve) => (
                            <button
                              key={cve}
                              onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(cve)}`)}
                              className="px-2 py-0.5 rounded-md font-mono text-[11px] bg-red-500/15 text-red-300 border border-red-500/35 hover:bg-red-500/30 cursor-pointer transition"
                              title={`Inspect ${cve} in Threat Intelligence`}
                            >
                              {cve} &rarr;
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* 2. TLS Certificate */}
                  <div className="sh-panel rounded-2xl p-5 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h4 className="font-display font-bold text-sm">TLS / SSL Certificate</h4>
                      {domainResult.tls?.protocol && (
                        <span className="px-2 py-0.5 rounded-md font-mono text-[10px] bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                          {domainResult.tls.protocol}
                        </span>
                      )}
                    </div>
                    {domainResult.tls?.available ? (
                      <div className="space-y-2">
                        <div className={`p-2.5 rounded-xl space-y-1 ${isDark ? "bg-black/30" : "bg-slate-50"}`}>
                          <p><span className="text-slate-500">Issuer:</span> <strong>{domainResult.tls.issuer_org || "Unknown"}</strong></p>
                          <p>
                            <span className="text-slate-500">Expires:</span>{" "}
                            <strong className={(domainResult.tls.days_remaining ?? 99) < 14 ? "text-amber-400" : "text-emerald-400"}>
                              {domainResult.tls.days_remaining != null ? `${domainResult.tls.days_remaining} days remaining` : domainResult.tls.not_after}
                            </strong>
                          </p>
                        </div>
                        {(domainResult.tls.sans || []).length > 0 && (
                          <div>
                            <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Subject Alt Names ({domainResult.tls.sans.length})</p>
                            <div className="flex flex-wrap gap-1 max-h-28 overflow-y-auto">
                              {domainResult.tls.sans.slice(0, 12).map((san) => (
                                <span key={san} className={`px-2 py-0.5 rounded font-mono text-[10px] ${isDark ? "bg-white/[0.05] text-slate-300" : "bg-slate-100 text-slate-700"}`}>
                                  {san}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-slate-400">Port 443 TLS handshake not reachable on target.</p>
                    )}
                  </div>

                  {/* 3. HTTP Security Headers */}
                  <div className="sh-panel rounded-2xl p-5 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h4 className="font-display font-bold text-sm">HTTP Security Headers</h4>
                      <span className={`px-2 py-0.5 rounded-md font-mono text-[10px] font-bold border ${gradeTheme.pill}`}>
                        Grade {gradeLetter || "N/A"}
                      </span>
                    </div>
                    {domainResult.http_headers?.available ? (
                      <div className="space-y-2">
                        <p className="text-slate-400">
                          Server: <span className="font-mono text-slate-200">{domainResult.http_headers.server || "Hidden / Stripped"}</span>
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {Object.keys(domainResult.http_headers.present || {}).map((h) => (
                            <span key={h} className="px-2 py-0.5 rounded-md bg-emerald-500/15 text-emerald-300 border border-emerald-500/25 font-mono text-[10px]">
                              ✓ {h}
                            </span>
                          ))}
                          {(domainResult.http_headers.missing || []).map((h) => (
                            <span key={h} className="px-2 py-0.5 rounded-md bg-red-500/15 text-red-300 border border-red-500/25 font-mono text-[10px]">
                              ✕ {h}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <p className="text-slate-400">HTTP/HTTPS endpoint did not return headers.</p>
                    )}
                  </div>

                  {/* 4. RDAP Registration */}
                  <div className="sh-panel rounded-2xl p-5 space-y-2.5">
                    <h4 className="font-display font-bold text-sm">RDAP Registration</h4>
                    {domainResult.rdap?.found ? (
                      <div className="space-y-1.5">
                        <p><span className="text-slate-500">Registrar / Org:</span> <strong>{domainResult.rdap.registrar || domainResult.rdap.name || "N/A"}</strong></p>
                        {domainResult.rdap.created && <p><span className="text-slate-500">Created:</span> <span className="font-mono">{domainResult.rdap.created.split("T")[0]}</span></p>}
                        {domainResult.rdap.expires && <p><span className="text-slate-500">Expires:</span> <span className="font-mono">{domainResult.rdap.expires.split("T")[0]}</span></p>}
                        {(domainResult.rdap.nameservers || []).length > 0 && (
                          <div className="pt-1">
                            <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Nameservers</p>
                            <div className="flex flex-wrap gap-1">
                              {domainResult.rdap.nameservers.slice(0, 6).map((ns) => (
                                <span key={ns} className={`px-2 py-0.5 rounded font-mono text-[10px] ${isDark ? "bg-black/30 text-slate-300" : "bg-slate-100 text-slate-700"}`}>
                                  {ns}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-slate-400">No RDAP registration record returned.</p>
                    )}
                  </div>

                  {/* 5. DNS Records */}
                  <div className="sh-panel rounded-2xl p-5 space-y-2.5">
                    <h4 className="font-display font-bold text-sm">DNS Records (DoH)</h4>
                    <div className="space-y-1.5 max-h-56 overflow-y-auto">
                      {["A", "AAAA", "MX", "NS", "CAA", "TXT"].map((rt) => {
                        const vals = domainResult.dns?.records?.[rt] || [];
                        if (!vals.length) return null;
                        return (
                          <div key={rt} className={`p-2 rounded-lg flex items-start gap-2 ${isDark ? "bg-black/30" : "bg-slate-50"}`}>
                            <span className="font-mono font-bold text-cyan-400 w-10 shrink-0">{rt}</span>
                            <span className={`font-mono text-[11px] break-all ${isDark ? "text-slate-300" : "text-slate-700"}`}>
                              {vals.slice(0, 3).join(", ")}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* 6. CT Subdomains */}
                  <div className="sh-panel rounded-2xl p-5 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="font-display font-bold text-sm">
                        CT Subdomains <span className="font-mono text-purple-400">({filteredSubdomains.length})</span>
                      </h4>
                      {filteredSubdomains.length > 0 && (
                        <button
                          onClick={() => copyText(filteredSubdomains.join("\n"), `Copied ${filteredSubdomains.length} subdomains`)}
                          className="text-[11px] font-semibold text-cyan-400 hover:underline cursor-pointer"
                        >
                          Copy All
                        </button>
                      )}
                    </div>
                    <input
                      type="text"
                      value={subFilter}
                      onChange={(e) => setSubFilter(e.target.value)}
                      placeholder="Filter subdomains..."
                      className={`w-full px-3 py-1.5 rounded-lg border text-xs font-mono focus:outline-none ${inputClass}`}
                    />
                    {filteredSubdomains.length > 0 ? (
                      <div className="max-h-44 overflow-y-auto space-y-1 pr-1">
                        {filteredSubdomains.slice(0, 80).map((sub) => (
                          <div
                            key={sub}
                            className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg group ${
                              isDark ? "bg-black/25 hover:bg-white/[0.05]" : "bg-slate-50 hover:bg-slate-100"
                            }`}
                          >
                            <span className="font-mono text-[11px] truncate">{sub}</span>
                            <button
                              onClick={() => runDomainRecon(sub)}
                              className="text-[10px] font-semibold text-cyan-400 opacity-70 group-hover:opacity-100 shrink-0 cursor-pointer"
                            >
                              Scan &rarr;
                            </button>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-slate-400">No subdomains matched in crt.sh logs.</p>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export default ReconSuite;
