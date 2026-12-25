import React, { useState, useEffect, useRef, useContext, useMemo, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const HISTORY_KEY = "sh_recon_history_v1";

const RISK_BADGE = {
  CRITICAL: "bg-red-500/15 text-red-400 border-red-500/30",
  HIGH: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  MEDIUM: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  LOW: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  CLEAN: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
};

const GRADE_BADGE = {
  A: "text-emerald-400",
  B: "text-green-400",
  C: "text-amber-400",
  D: "text-orange-400",
  F: "text-red-400",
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
    const next = [item, ...prev].slice(0, 10);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    return next;
  } catch {
    return [];
  }
}

const InlineProgress = ({ label, isDark }) => {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    setElapsed(0);
    const id = setInterval(() => setElapsed((e) => +(e + 0.1).toFixed(1)), 100);
    return () => clearInterval(id);
  }, [label]);

  return (
    <div className="app-surface rounded-lg overflow-hidden">
      <div className="h-[2px] progress-indeterminate" />
      <div className="px-4 py-3 flex items-center justify-between text-[13px]">
        <span className={isDark ? "text-zinc-300" : "text-zinc-700"}>{label}</span>
        <span className="font-mono tabular-nums text-[12px] text-zinc-500">{elapsed.toFixed(1)}s</span>
      </div>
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

  const [recentScans, setRecentScans] = useState(() => loadHistory());
  const [toast, setToast] = useState("");

  // Username state
  const [catalog, setCatalog] = useState(null);
  const [usernameInput, setUsernameInput] = useState("");
  const [selectedCategories, setSelectedCategories] = useState([]);
  const [showScope, setShowScope] = useState(false);
  const [hunterLoading, setHunterLoading] = useState(false);
  const [hunterError, setHunterError] = useState("");
  const [hunterResult, setHunterResult] = useState(null);
  const [resultCategoryFilter, setResultCategoryFilter] = useState("All");
  const [profileSearch, setProfileSearch] = useState("");
  const [profileSort, setProfileSort] = useState("confidence");
  const [viewMode, setViewMode] = useState("table");

  // Email state
  const [emailInput, setEmailInput] = useState("");
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailError, setEmailError] = useState("");
  const [emailResult, setEmailResult] = useState(null);

  // Domain state
  const [domainInput, setDomainInput] = useState("");
  const [domainLoading, setDomainLoading] = useState(false);
  const [domainError, setDomainError] = useState("");
  const [domainResult, setDomainResult] = useState(null);
  const [subFilter, setSubFilter] = useState("");

  const lastAutoRunRef = useRef("");

  const showToast = (msg) => {
    setToast(msg);
    setTimeout(() => setToast(""), 2000);
  };

  const copyText = (text, label = "Copied") => {
    navigator.clipboard?.writeText(text).then(() => showToast(label)).catch(() => {});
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

  const runUsernameHunt = useCallback(
    async (overrideUser) => {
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
          setHunterError(data.error || "Username search failed");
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
        setHunterError("Unable to reach backend API");
      } finally {
        setHunterLoading(false);
      }
    },
    [usernameInput, selectedCategories]
  );

  const runEmailIntel = useCallback(
    async (overrideEmail) => {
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
          setEmailError(data.error || "Email lookup failed");
        } else {
          setEmailResult(data.result);
          setRecentScans(
            saveHistoryItem({
              tab: "email",
              target,
              meta: `${data.result.risk_level}`,
              ts: Date.now(),
            })
          );
        }
      } catch {
        setEmailError("Unable to reach backend API");
      } finally {
        setEmailLoading(false);
      }
    },
    [emailInput]
  );

  const runDomainRecon = useCallback(
    async (overrideTarget) => {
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
          setDomainError(data.error || "Domain scan failed");
        } else {
          setDomainResult(data.result);
          setRecentScans(
            saveHistoryItem({
              tab: "domain",
              target: data.result.target || target,
              meta: `${data.result.summary?.open_ports?.length || 0} ports`,
              ts: Date.now(),
            })
          );
        }
      } catch {
        setDomainError("Unable to reach backend API");
      } finally {
        setDomainLoading(false);
      }
    },
    [domainInput]
  );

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
    if (!filteredProfiles.length) return;
    const esc = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const rows = [
      ["Platform", "Category", "Verification", "URL", "Display Name", "Location", "Latency (ms)"].join(","),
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
    downloadFile(rows.join("\n"), `shadowhorn_${hunterResult.username}.csv`, "text/csv;charset=utf-8");
  };

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = isDark
    ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
    : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500";
  const primaryBtnCls = isDark
    ? "bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-40"
    : "bg-zinc-900 text-white hover:bg-zinc-800 disabled:opacity-40";
  const secondaryBtnCls = isDark
    ? "bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27]"
    : "bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50";
  const rowHoverCls = isDark ? "hover:bg-white/[0.025]" : "hover:bg-zinc-50";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        {toast && (
          <div
            className={`fixed bottom-5 right-5 z-50 px-3.5 py-2 rounded-md border text-[12px] font-medium shadow-lg ${
              isDark
                ? "bg-[#16181f] border-[#2e313d] text-zinc-100"
                : "bg-zinc-900 border-zinc-800 text-white"
            }`}
          >
            {toast}
          </div>
        )}

        <div className="max-w-[1360px] w-full mx-auto space-y-5 pb-10">
          {/* Clean Page Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Recon</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Investigate usernames, email addresses, domains, and exposed infrastructure without external API keys.
              </p>
            </div>
            {catalog && (
              <span className={`text-[12px] font-mono ${mutedCls}`}>
                {catalog.total_sites} sites indexed ({catalog.api_backed_sites} API-backed)
              </span>
            )}
          </div>

          {/* Clean Underline Tab Bar */}
          <div className={`flex items-center justify-between gap-4 border-b ${borderCls}`}>
            <div className="flex items-center gap-6 -mb-px">
              {[
                { id: "username", label: "Username" },
                { id: "email", label: "Email" },
                { id: "domain", label: "Domain & Infrastructure" },
              ].map((tab) => {
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => switchTab(tab.id)}
                    className={`pb-2.5 text-[13px] font-medium border-b-2 transition cursor-pointer ${
                      active
                        ? isDark
                          ? "border-zinc-100 text-zinc-100"
                          : "border-zinc-900 text-zinc-900"
                        : `border-transparent ${mutedCls} ${isDark ? "hover:text-zinc-200" : "hover:text-zinc-800"}`
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            {recentScans.length > 0 && (
              <div className="hidden md:flex items-center gap-1.5 pb-2 overflow-x-auto max-w-md">
                <span className={`text-[11px] ${mutedCls} mr-1`}>Recent:</span>
                {recentScans.slice(0, 4).map((item) => (
                  <button
                    key={`${item.tab}-${item.target}`}
                    onClick={() => {
                      switchTab(item.tab);
                      if (item.tab === "username") runUsernameHunt(item.target);
                      else if (item.tab === "email") runEmailIntel(item.target);
                      else runDomainRecon(item.target);
                    }}
                    className={`px-2 py-0.5 rounded border text-[11px] font-mono truncate max-w-[130px] transition cursor-pointer ${secondaryBtnCls}`}
                  >
                    {item.target}
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* ===================== TAB 1: USERNAME ===================== */}
          {activeTab === "username" && (
            <div className="space-y-5">
              <div className="app-surface rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && runUsernameHunt()}
                    placeholder="Enter username or handle (e.g. torvalds)"
                    className={`flex-1 min-w-[240px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
                  />
                  {catalog?.categories && (
                    <button
                      onClick={() => setShowScope(!showScope)}
                      className={`h-9 px-3 rounded-md border text-[12px] font-medium cursor-pointer transition ${secondaryBtnCls}`}
                    >
                      Scope: {selectedCategories.length ? `${selectedCategories.length} selected` : `All (${catalog.total_sites})`}
                    </button>
                  )}
                  <button
                    onClick={() => runUsernameHunt()}
                    disabled={hunterLoading || !usernameInput.trim()}
                    className={`h-9 px-4 rounded-md text-[13px] font-medium transition cursor-pointer ${primaryBtnCls}`}
                  >
                    {hunterLoading ? "Searching..." : "Search"}
                  </button>
                </div>

                <div className={`flex flex-wrap items-center gap-2 text-[12px] ${mutedCls}`}>
                  <span>Examples:</span>
                  {["torvalds", "gvanrossum", "furious-05"].map((s) => (
                    <button
                      key={s}
                      onClick={() => runUsernameHunt(s)}
                      disabled={hunterLoading}
                      className={`font-mono hover:underline cursor-pointer ${isDark ? "text-zinc-300" : "text-zinc-700"}`}
                    >
                      {s}
                    </button>
                  ))}
                </div>

                {showScope && catalog?.categories && (
                  <div className={`pt-3 border-t flex flex-wrap gap-1.5 ${borderCls}`}>
                    <button
                      onClick={() => setSelectedCategories([])}
                      className={`px-2.5 py-1 rounded-md text-[11px] font-medium border cursor-pointer ${
                        selectedCategories.length === 0 ? primaryBtnCls + " border-transparent" : secondaryBtnCls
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
                          className={`px-2.5 py-1 rounded-md text-[11px] font-medium border cursor-pointer ${
                            active ? primaryBtnCls + " border-transparent" : secondaryBtnCls
                          }`}
                        >
                          {cat} ({count})
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {hunterLoading && (
                <InlineProgress
                  label={`Querying ${selectedCategories.length ? "selected" : catalog?.total_sites || 126} platforms for ${usernameInput}...`}
                  isDark={isDark}
                />
              )}

              {hunterError && (
                <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">
                  {hunterError}
                </div>
              )}

              {hunterResult && (
                <div className="space-y-4">
                  {/* Flat Bordered Summary Strip */}
                  <div className={`app-surface rounded-lg grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x ${divideCls}`}>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Accounts Matched</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">
                        {hunterResult.total_found}
                        <span className={`text-[12px] font-normal ml-1 ${mutedCls}`}>/ {hunterResult.total_checked}</span>
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>High Confidence</div>
                      <div className="text-xl font-semibold tabular-nums mt-1 text-emerald-400">
                        {hunterResult.high_confidence_found}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Duration</div>
                      <div className="text-xl font-semibold font-mono tabular-nums mt-1">
                        {hunterResult.elapsed_seconds}s
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Extracted Pivots</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">
                        {(hunterResult.pivots?.emails?.length || 0) +
                          (hunterResult.pivots?.websites?.length || 0) +
                          (hunterResult.pivots?.locations?.length || 0)}
                      </div>
                    </div>
                  </div>

                  {/* Extracted Pivots */}
                  {((hunterResult.pivots?.emails?.length || 0) > 0 ||
                    (hunterResult.pivots?.websites?.length || 0) > 0 ||
                    (hunterResult.pivots?.locations?.length || 0) > 0) && (
                    <div className="app-surface rounded-lg px-4 py-3 flex flex-wrap items-center gap-2 text-[12px]">
                      <span className={`font-medium mr-1 ${mutedCls}`}>Pivots:</span>
                      {(hunterResult.pivots?.emails || []).map((em) => (
                        <button
                          key={em}
                          onClick={() => {
                            switchTab("email");
                            runEmailIntel(em);
                          }}
                          className={`px-2 py-0.5 rounded border font-mono cursor-pointer transition ${secondaryBtnCls}`}
                        >
                          {em} &rarr;
                        </button>
                      ))}
                      {(hunterResult.pivots?.websites || []).map((ws) => (
                        <button
                          key={ws}
                          onClick={() => {
                            switchTab("domain");
                            runDomainRecon(ws);
                          }}
                          className={`px-2 py-0.5 rounded border font-mono cursor-pointer transition ${secondaryBtnCls}`}
                        >
                          {ws.replace(/^https?:\/\//, "").slice(0, 36)} &rarr;
                        </button>
                      ))}
                      {(hunterResult.pivots?.locations || []).map((loc) => (
                        <span key={loc} className={`px-2 py-0.5 rounded border ${borderCls} ${mutedCls}`}>
                          {loc}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Results Container */}
                  <div className="app-surface rounded-lg overflow-hidden">
                    <div className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-3 ${borderCls}`}>
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          value={profileSearch}
                          onChange={(e) => setProfileSearch(e.target.value)}
                          placeholder="Filter results..."
                          className={`h-8 px-2.5 rounded-md border text-[12px] w-44 focus:outline-none ${inputCls}`}
                        />
                        <select
                          value={resultCategoryFilter}
                          onChange={(e) => setResultCategoryFilter(e.target.value)}
                          className={`h-8 px-2 rounded-md border text-[12px] focus:outline-none cursor-pointer ${inputCls}`}
                        >
                          <option value="All">All categories ({hunterResult.total_found})</option>
                          {Object.entries(hunterResult.categories_breakdown || {}).map(([cat, cnt]) => (
                            <option key={cat} value={cat}>
                              {cat} ({cnt})
                            </option>
                          ))}
                        </select>
                        <select
                          value={profileSort}
                          onChange={(e) => setProfileSort(e.target.value)}
                          className={`h-8 px-2 rounded-md border text-[12px] focus:outline-none cursor-pointer ${inputCls}`}
                        >
                          <option value="confidence">Sort: Confidence</option>
                          <option value="latency">Sort: Fastest</option>
                          <option value="az">Sort: A–Z</option>
                        </select>
                      </div>

                      <div className="flex items-center gap-1.5">
                        <div className={`inline-flex rounded-md border p-0.5 ${borderCls}`}>
                          {["table", "cards"].map((m) => (
                            <button
                              key={m}
                              onClick={() => setViewMode(m)}
                              className={`px-2 py-0.5 rounded text-[11px] font-medium capitalize cursor-pointer ${
                                viewMode === m
                                  ? isDark
                                    ? "bg-white/10 text-white"
                                    : "bg-zinc-200 text-zinc-900"
                                  : mutedCls
                              }`}
                            >
                              {m}
                            </button>
                          ))}
                        </div>
                        <button
                          onClick={() => navigate(`/node-visualization?recon=username&target=${encodeURIComponent(hunterResult.username)}`)}
                          className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                        >
                          Open in Graph &rarr;
                        </button>
                        <button
                          onClick={() => copyText(filteredProfiles.map((p) => p.url).join("\n"), `Copied ${filteredProfiles.length} URLs`)}
                          className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                        >
                          Copy URLs
                        </button>
                        <button
                          onClick={exportProfilesCSV}
                          className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                        >
                          CSV
                        </button>
                        <button
                          onClick={() => downloadFile(JSON.stringify(hunterResult, null, 2), `shadowhorn_${hunterResult.username}.json`)}
                          className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                        >
                          JSON
                        </button>
                      </div>
                    </div>

                    {filteredProfiles.length === 0 ? (
                      <div className={`p-8 text-center text-[13px] ${mutedCls}`}>
                        No profiles match the current filter.
                      </div>
                    ) : viewMode === "table" ? (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[13px]">
                          <thead>
                            <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                              <th className="py-2.5 px-4">Platform</th>
                              <th className="py-2.5 px-3">Category</th>
                              <th className="py-2.5 px-3">Verification</th>
                              <th className="py-2.5 px-3">Profile Details</th>
                              <th className="py-2.5 px-3">URL</th>
                              <th className="py-2.5 px-4 text-right">Latency</th>
                            </tr>
                          </thead>
                          <tbody className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-100"}`}>
                            {filteredProfiles.map((p) => {
                              const meta = p.metadata || {};
                              return (
                                <tr key={`${p.site}-${p.url}`} className={`transition ${rowHoverCls}`}>
                                  <td className="py-2.5 px-4 font-medium whitespace-nowrap">
                                    <div className="flex items-center gap-2">
                                      {meta.avatar_url && (
                                        <img
                                          src={meta.avatar_url}
                                          alt=""
                                          className="w-5 h-5 rounded-full object-cover shrink-0 bg-zinc-800"
                                          onError={(e) => {
                                            e.currentTarget.style.display = "none";
                                          }}
                                        />
                                      )}
                                      <span>{p.site}</span>
                                    </div>
                                  </td>
                                  <td className={`py-2.5 px-3 text-[12px] whitespace-nowrap ${mutedCls}`}>
                                    {p.category}
                                  </td>
                                  <td className="py-2.5 px-3 whitespace-nowrap">
                                    <span
                                      className={`inline-block px-1.5 py-0.5 rounded text-[11px] font-medium border ${
                                        p.verification === "json_api"
                                          ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/25"
                                          : isDark
                                          ? "bg-[#16181f] text-zinc-400 border-[#262934]"
                                          : "bg-zinc-100 text-zinc-600 border-zinc-200"
                                      }`}
                                    >
                                      {p.verification === "json_api" ? "API Verified" : "Matched"}
                                    </span>
                                  </td>
                                  <td className={`py-2.5 px-3 text-[12px] max-w-xs truncate ${mutedCls}`}>
                                    {meta.display_name || meta.bio || "—"}
                                  </td>
                                  <td className="py-2.5 px-3 max-w-xs truncate">
                                    <a
                                      href={p.url}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="font-mono text-[12px] text-blue-400 hover:underline"
                                    >
                                      {p.url.replace(/^https?:\/\//, "")}
                                    </a>
                                  </td>
                                  <td className={`py-2.5 px-4 text-right font-mono tabular-nums text-[12px] whitespace-nowrap ${mutedCls}`}>
                                    {p.latency_ms}ms
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                        {filteredProfiles.map((p) => {
                          const meta = p.metadata || {};
                          return (
                            <a
                              key={`${p.site}-${p.url}`}
                              href={p.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className={`p-3.5 rounded-lg border transition flex flex-col justify-between gap-2 ${borderCls} ${
                                isDark ? "bg-[#0d0e12] hover:border-[#2e313d]" : "bg-zinc-50/50 hover:border-zinc-300"
                              }`}
                            >
                              <div>
                                <div className="flex items-center justify-between gap-2">
                                  <div className="flex items-center gap-2 min-w-0">
                                    {meta.avatar_url && (
                                      <img
                                        src={meta.avatar_url}
                                        alt=""
                                        className="w-6 h-6 rounded-full object-cover shrink-0"
                                        onError={(e) => {
                                          e.currentTarget.style.display = "none";
                                        }}
                                      />
                                    )}
                                    <span className="font-medium text-[13px] truncate">{p.site}</span>
                                  </div>
                                  <span className={`text-[11px] shrink-0 ${mutedCls}`}>{p.category}</span>
                                </div>
                                {(meta.display_name || meta.bio) && (
                                  <p className={`text-[12px] line-clamp-2 mt-1.5 ${mutedCls}`}>
                                    {meta.display_name ? `${meta.display_name} — ` : ""}
                                    {meta.bio || ""}
                                  </p>
                                )}
                              </div>
                              <div className="flex items-center justify-between gap-2 text-[11px] font-mono pt-1">
                                <span className="text-blue-400 truncate">{p.url.replace(/^https?:\/\//, "")}</span>
                                <span className={mutedCls}>{p.latency_ms}ms</span>
                              </div>
                            </a>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ===================== TAB 2: EMAIL ===================== */}
          {activeTab === "email" && (
            <div className="space-y-5">
              <div className="app-surface rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap gap-2">
                  <input
                    type="email"
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && runEmailIntel()}
                    placeholder="Enter email address (e.g. torvalds@linux-foundation.org)"
                    className={`flex-1 min-w-[240px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
                  />
                  <button
                    onClick={() => runEmailIntel()}
                    disabled={emailLoading || !emailInput.trim()}
                    className={`h-9 px-4 rounded-md text-[13px] font-medium transition cursor-pointer ${primaryBtnCls}`}
                  >
                    {emailLoading ? "Analyzing..." : "Analyze"}
                  </button>
                </div>
                <div className={`flex flex-wrap items-center gap-2 text-[12px] ${mutedCls}`}>
                  <span>Examples:</span>
                  {["torvalds@linux-foundation.org", "security@github.com"].map((s) => (
                    <button
                      key={s}
                      onClick={() => runEmailIntel(s)}
                      disabled={emailLoading}
                      className={`font-mono hover:underline cursor-pointer ${isDark ? "text-zinc-300" : "text-zinc-700"}`}
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>

              {emailLoading && <InlineProgress label={`Running 7 intelligence probes on ${emailInput}...`} isDark={isDark} />}

              {emailError && (
                <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">
                  {emailError}
                </div>
              )}

              {emailResult && (
                <div className="space-y-4">
                  {/* Dossier Header */}
                  <div className="app-surface rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h2 className="font-mono text-base font-semibold">{emailResult.email}</h2>
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-medium border ${
                            RISK_BADGE[emailResult.risk_level] || RISK_BADGE.LOW
                          }`}
                        >
                          {emailResult.risk_level} · {emailResult.risk_score}/100
                        </span>
                      </div>
                      <p className={`text-[12px] mt-1 ${mutedCls}`}>
                        {emailResult.domain_info?.domain_type} &bull; Mail host: {emailResult.dns_security?.mail_provider} &bull; {emailResult.elapsed_seconds}s
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => navigate(`/node-visualization?recon=email&target=${encodeURIComponent(emailResult.email)}`)}
                        className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                      >
                        Open in Graph &rarr;
                      </button>
                      <button
                        onClick={() => {
                          switchTab("domain");
                          runDomainRecon(emailResult.domain_info?.domain);
                        }}
                        className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                      >
                        Scan {emailResult.domain_info?.domain} &rarr;
                      </button>
                      <button
                        onClick={() => downloadFile(JSON.stringify(emailResult, null, 2), `shadowhorn_email_${emailResult.email}.json`)}
                        className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                      >
                        Export JSON
                      </button>
                    </div>
                  </div>

                  {/* Clean 2-Column Structured Dossier */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-[13px]">
                    {/* DNS & Deliverability */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Deliverability &amp; DNS Security
                      </div>
                      <div className={`divide-y ${divideCls}`}>
                        {[
                          { k: "Mail Provider", v: emailResult.dns_security?.mail_provider || "Unknown" },
                          { k: "MX Record", v: emailResult.dns_security?.has_mx ? "Configured" : "Missing", ok: emailResult.dns_security?.has_mx },
                          { k: "SPF Policy", v: emailResult.dns_security?.has_spf ? "Present" : "Missing", ok: emailResult.dns_security?.has_spf },
                          {
                            k: "DMARC Policy",
                            v: emailResult.dns_security?.dmarc_policy || "None",
                            ok: ["reject", "quarantine"].includes(emailResult.dns_security?.dmarc_policy),
                          },
                        ].map((row) => (
                          <div key={row.k} className="px-4 py-2.5 flex items-center justify-between text-[13px]">
                            <span className={mutedCls}>{row.k}</span>
                            <span className={`font-mono text-[12px] ${row.ok === true ? "text-emerald-400" : row.ok === false ? "text-amber-400" : ""}`}>
                              {row.v}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Exposure & Compromise */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Breach &amp; Stealer Exposure
                      </div>
                      <div className={`divide-y ${divideCls}`}>
                        <div className="px-4 py-3 flex items-start justify-between gap-4">
                          <span className={mutedCls}>Public Breaches (XposedOrNot)</span>
                          <span className={`font-mono text-[12px] font-medium ${(emailResult.breaches?.breach_count || 0) > 0 ? "text-red-400" : "text-emerald-400"}`}>
                            {emailResult.breaches?.breach_count || 0} found
                          </span>
                        </div>
                        {emailResult.breaches?.breaches?.length > 0 && (
                          <div className="px-4 py-2.5 flex flex-wrap gap-1.5">
                            {emailResult.breaches.breaches.slice(0, 14).map((b, i) => (
                              <span key={i} className="px-2 py-0.5 rounded text-[11px] font-mono bg-red-500/10 text-red-400 border border-red-500/25">
                                {b.name || b}
                              </span>
                            ))}
                          </div>
                        )}
                        <div className="px-4 py-3 flex items-center justify-between gap-4">
                          <span className={mutedCls}>Info-Stealer Logs (HudsonRock)</span>
                          {emailResult.hudsonrock?.compromised ? (
                            <span className="font-mono text-[12px] font-medium text-red-400">
                              Compromised ({emailResult.hudsonrock.stealers_count} log(s))
                            </span>
                          ) : (
                            <span className="font-mono text-[12px] text-emerald-400">No infections reported</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Gravatar & OpenPGP */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Identity &amp; OpenPGP Keys
                      </div>
                      <div className="p-4 space-y-4 text-[13px]">
                        <div>
                          <div className={`text-[11px] font-medium mb-1.5 ${mutedCls}`}>Gravatar</div>
                          {emailResult.gravatar?.found ? (
                            <div className="flex items-center gap-3">
                              {emailResult.gravatar.avatar_url && (
                                <img src={emailResult.gravatar.avatar_url} alt="" className="w-10 h-10 rounded-full object-cover" />
                              )}
                              <div className="min-w-0">
                                <div className="font-medium">{emailResult.gravatar.display_name || "Profile Found"}</div>
                                {emailResult.gravatar.location && <div className={`text-[12px] ${mutedCls}`}>{emailResult.gravatar.location}</div>}
                              </div>
                            </div>
                          ) : (
                            <div className={`text-[12px] ${mutedCls}`}>No Gravatar record found.</div>
                          )}
                        </div>

                        <div className={`pt-3 border-t ${borderCls}`}>
                          <div className={`text-[11px] font-medium mb-1.5 ${mutedCls}`}>OpenPGP Keyservers</div>
                          {emailResult.pgp?.found ? (
                            <div className="space-y-1.5">
                              {(emailResult.pgp.uids || []).slice(0, 4).map((uid) => (
                                <div key={uid} className="font-mono text-[12px] truncate">
                                  {uid}
                                </div>
                              ))}
                              {emailResult.pgp.alternate_emails?.length > 0 && (
                                <div className="flex flex-wrap gap-1.5 pt-1">
                                  {emailResult.pgp.alternate_emails.map((alt) => (
                                    <button
                                      key={alt}
                                      onClick={() => runEmailIntel(alt)}
                                      className={`px-2 py-0.5 rounded border font-mono text-[11px] cursor-pointer ${secondaryBtnCls}`}
                                    >
                                      Pivot: {alt} &rarr;
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                          ) : (
                            <div className={`text-[12px] ${mutedCls}`}>No public keys indexed.</div>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Linked Developer Accounts */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Linked Accounts
                      </div>
                      <div className="p-4">
                        {emailResult.github?.found ? (
                          <div className="space-y-2">
                            {emailResult.github.accounts.map((acc) => (
                              <div key={acc.username} className="flex items-center justify-between py-1">
                                <a href={acc.url} target="_blank" rel="noreferrer" className="font-mono text-[13px] text-blue-400 hover:underline">
                                  github.com/{acc.username}
                                </a>
                                <button
                                  onClick={() => {
                                    switchTab("username");
                                    runUsernameHunt(acc.username);
                                  }}
                                  className={`h-7 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                                >
                                  Search handle &rarr;
                                </button>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <p className={`text-[12px] ${mutedCls}`}>No public GitHub accounts matched this email.</p>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ===================== TAB 3: DOMAIN & INFRA ===================== */}
          {activeTab === "domain" && (
            <div className="space-y-5">
              <div className="app-surface rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && runDomainRecon()}
                    placeholder="Enter domain, URL, or public IP (e.g. scanme.nmap.org)"
                    className={`flex-1 min-w-[240px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
                  />
                  <button
                    onClick={() => runDomainRecon()}
                    disabled={domainLoading || !domainInput.trim()}
                    className={`h-9 px-4 rounded-md text-[13px] font-medium transition cursor-pointer ${primaryBtnCls}`}
                  >
                    {domainLoading ? "Scanning..." : "Scan"}
                  </button>
                </div>
                <div className={`flex flex-wrap items-center gap-2 text-[12px] ${mutedCls}`}>
                  <span>Examples:</span>
                  {["scanme.nmap.org", "github.com", "cloudflare.com"].map((s) => (
                    <button
                      key={s}
                      onClick={() => runDomainRecon(s)}
                      disabled={domainLoading}
                      className={`font-mono hover:underline cursor-pointer ${isDark ? "text-zinc-300" : "text-zinc-700"}`}
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>

              {domainLoading && <InlineProgress label={`Running DNS, multi-source subdomains, live HTTP tech probing, ASN/BGP, InternetDB, TLS & Wayback for ${domainInput}...`} isDark={isDark} />}

              {domainError && (
                <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">
                  {domainError}
                </div>
              )}

              {domainResult && (
                <div className="space-y-4">
                  {/* Asset Header */}
                  <div className="app-surface rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h2 className="font-mono text-base font-semibold">{domainResult.target}</h2>
                        <span className={`px-2 py-0.5 rounded text-[11px] font-mono border ${borderCls} ${mutedCls}`}>
                          DNSSEC: {domainResult.summary?.dnssec ? "Signed" : "Unsigned"}
                        </span>
                        {domainResult.summary?.asn_number && (
                          <span className={`px-2 py-0.5 rounded text-[11px] font-mono border ${borderCls} ${mutedCls}`}>
                            {domainResult.summary.asn_number}{domainResult.summary.asn_org ? ` · ${domainResult.summary.asn_org}` : ""}
                          </span>
                        )}
                      </div>
                      <p className={`text-[12px] font-mono mt-1 ${mutedCls}`}>
                        IPs: {(domainResult.summary?.resolved_ips || []).slice(0, 4).join(", ") || "None"} &bull; {domainResult.elapsed_seconds}s
                      </p>
                      {(domainResult.summary?.technologies || []).length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-2">
                          {domainResult.summary.technologies.map((tech) => (
                            <span
                              key={tech}
                              className={`px-1.5 py-0.5 rounded text-[11px] border ${
                                isDark ? "bg-[#16181f] border-[#262934] text-zinc-300" : "bg-zinc-50 border-zinc-200 text-zinc-700"
                              }`}
                            >
                              {tech}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        onClick={() => navigate(`/node-visualization?recon=domain&target=${encodeURIComponent(domainResult.target)}`)}
                        className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                      >
                        Open in Graph &rarr;
                      </button>
                      {(domainResult.summary?.resolved_ips || []).slice(0, 2).map((ip) => (
                        <button
                          key={ip}
                          onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(ip)}`)}
                          className={`h-8 px-2.5 rounded-md border font-mono text-[12px] cursor-pointer ${secondaryBtnCls}`}
                        >
                          CTI: {ip} &rarr;
                        </button>
                      ))}
                      <button
                        onClick={() => downloadFile(JSON.stringify(domainResult, null, 2), `shadowhorn_recon_${domainResult.target}.json`)}
                        className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                      >
                        Export JSON
                      </button>
                    </div>
                  </div>

                  {/* Single-Row 6-Column Summary Bar */}
                  <div className={`app-surface rounded-lg grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x ${divideCls}`}>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>HTTP Headers</div>
                      <div className={`text-xl font-semibold font-mono mt-1 ${GRADE_BADGE[domainResult.summary?.http_security_grade] || ""}`}>
                        {domainResult.summary?.http_security_grade || "—"}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Live Web Assets</div>
                      <div className="text-xl font-semibold tabular-nums mt-1 text-emerald-400">
                        {domainResult.summary?.live_hosts_count ?? (domainResult.live_hosts?.length || 0)}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Open Ports</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">
                        {domainResult.summary?.open_ports?.length || 0}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Known CVEs</div>
                      <div className={`text-xl font-semibold tabular-nums mt-1 ${(domainResult.summary?.cves?.length || 0) > 0 ? "text-red-400" : ""}`}>
                        {domainResult.summary?.cves?.length || 0}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Subdomains</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">
                        {domainResult.summary?.subdomains_count || 0}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>TLS Expiry</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">
                        {domainResult.tls?.days_remaining != null ? `${domainResult.tls.days_remaining}d` : "—"}
                      </div>
                    </div>
                  </div>

                  {/* Live Web Assets & Fingerprinted Tech Stack */}
                  {(domainResult.live_hosts || []).length > 0 && (
                    <div className="app-surface rounded-lg overflow-hidden">
                      <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                        <span className="font-semibold text-[13px]">
                          Live Web Assets &amp; Technology Stack{" "}
                          <span className={`font-mono font-normal ${mutedCls}`}>({domainResult.live_hosts.length})</span>
                        </span>
                        <span className={`text-[11px] font-mono ${mutedCls}`}>Active HTTP Probing</span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[12px]">
                          <thead>
                            <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                              <th className="py-2 px-4">Host</th>
                              <th className="py-2 px-3">Status</th>
                              <th className="py-2 px-3">Title</th>
                              <th className="py-2 px-3">Technologies</th>
                              <th className="py-2 px-3">Server</th>
                              <th className="py-2 px-4 text-right">Pivot</th>
                            </tr>
                          </thead>
                          <tbody className={`divide-y ${divideCls}`}>
                            {domainResult.live_hosts.map((lh) => (
                              <tr key={lh.host} className={`transition ${rowHoverCls}`}>
                                <td className="py-2 px-4 font-mono whitespace-nowrap">
                                  <a href={lh.url} target="_blank" rel="noopener noreferrer" className="text-blue-400 hover:underline">
                                    {lh.host}
                                  </a>
                                </td>
                                <td className="py-2 px-3 font-mono whitespace-nowrap">
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[11px] border ${
                                      lh.status_code >= 200 && lh.status_code < 300
                                        ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/25"
                                        : lh.status_code >= 300 && lh.status_code < 400
                                        ? "bg-blue-500/10 text-blue-400 border-blue-500/25"
                                        : "bg-amber-500/10 text-amber-400 border-amber-500/25"
                                    }`}
                                  >
                                    {lh.status_code}
                                  </span>
                                </td>
                                <td className={`py-2 px-3 max-w-[220px] truncate ${mutedCls}`}>{lh.title || "—"}</td>
                                <td className="py-2 px-3">
                                  <div className="flex flex-wrap gap-1">
                                    {(lh.technologies || []).length > 0 ? (
                                      lh.technologies.map((t) => (
                                        <span
                                          key={t}
                                          className={`px-1.5 py-0.5 rounded text-[10px] border ${
                                            isDark ? "bg-[#16181f] border-[#262934] text-zinc-300" : "bg-zinc-50 border-zinc-200 text-zinc-700"
                                          }`}
                                        >
                                          {t}
                                        </span>
                                      ))
                                    ) : (
                                      <span className={mutedCls}>—</span>
                                    )}
                                  </div>
                                </td>
                                <td className={`py-2 px-3 font-mono whitespace-nowrap ${mutedCls}`}>{lh.server || "—"}</td>
                                <td className="py-2 px-4 text-right whitespace-nowrap">
                                  {!lh.is_root && (
                                    <button
                                      onClick={() => runDomainRecon(lh.host)}
                                      className={`text-[11px] font-medium cursor-pointer ${mutedCls} hover:text-blue-400`}
                                    >
                                      Scan &rarr;
                                    </button>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* 2-Column Technical Inspection Grid */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-[13px]">
                    {/* Open Ports & CVEs */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                        <span className="font-semibold">Exposed Ports &amp; Vulnerabilities</span>
                        <span className={`text-[11px] font-mono ${mutedCls}`}>InternetDB</span>
                      </div>
                      <div className="p-4 space-y-4">
                        <div className="flex flex-wrap gap-1.5">
                          {(domainResult.summary?.open_ports || []).length > 0 ? (
                            domainResult.summary.open_ports.map((p) => (
                              <span
                                key={p}
                                className={`px-2 py-0.5 rounded font-mono text-[12px] border ${
                                  isDark ? "bg-[#16181f] border-[#262934] text-zinc-200" : "bg-zinc-50 border-zinc-200 text-zinc-800"
                                }`}
                              >
                                {p}{PORT_SERVICES[p] ? ` / ${PORT_SERVICES[p]}` : ""}
                              </span>
                            ))
                          ) : (
                            <span className={`text-[12px] ${mutedCls}`}>No open ports indexed.</span>
                          )}
                        </div>

                        {(domainResult.summary?.cpes || []).length > 0 && (
                          <div className={`pt-3 border-t space-y-1 ${borderCls}`}>
                            <div className={`text-[11px] font-medium ${mutedCls}`}>Detected CPEs</div>
                            {domainResult.summary.cpes.slice(0, 6).map((cpe) => (
                              <div key={cpe} className="font-mono text-[12px] truncate">
                                {cpe}
                              </div>
                            ))}
                          </div>
                        )}

                        {(domainResult.summary?.cves || []).length > 0 && (
                          <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                            <div className={`text-[11px] font-medium ${mutedCls}`}>Associated CVEs (click to enrich)</div>
                            <div className="flex flex-wrap gap-1.5">
                              {domainResult.summary.cves.slice(0, 14).map((cve) => (
                                <button
                                  key={cve}
                                  onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(cve)}`)}
                                  className="px-2 py-0.5 rounded font-mono text-[11px] bg-red-500/10 text-red-400 border border-red-500/25 hover:bg-red-500/20 cursor-pointer transition"
                                >
                                  {cve}
                                </button>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>

                    {/* DNS Records */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                        <span className="font-semibold">DNS Records</span>
                        <span className={`text-[11px] font-mono ${mutedCls}`}>DoH</span>
                      </div>
                      <div className={`divide-y max-h-72 overflow-y-auto ${divideCls}`}>
                        {["A", "AAAA", "MX", "NS", "CAA", "TXT"].map((rt) => {
                          const vals = domainResult.dns?.records?.[rt] || [];
                          if (!vals.length) return null;
                          return (
                            <div key={rt} className="px-4 py-2.5 flex items-start gap-3 text-[12px]">
                              <span className="font-mono font-semibold w-10 shrink-0">{rt}</span>
                              <span className={`font-mono break-all ${mutedCls}`}>{vals.slice(0, 4).join(", ")}</span>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {/* TLS & HTTP Headers */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold ${borderCls}`}>
                        TLS Certificate &amp; HTTP Security Headers
                      </div>
                      <div className="p-4 space-y-4 text-[12px]">
                        {domainResult.tls?.available ? (
                          <div className="space-y-1">
                            <div className="flex justify-between">
                              <span className={mutedCls}>Issuer</span>
                              <span className="font-medium">{domainResult.tls.issuer_org || "Unknown"}</span>
                            </div>
                            <div className="flex justify-between">
                              <span className={mutedCls}>Protocol</span>
                              <span className="font-mono">{domainResult.tls.protocol}</span>
                            </div>
                            <div className="flex justify-between">
                              <span className={mutedCls}>Valid Remaining</span>
                              <span className="font-mono">{domainResult.tls.days_remaining != null ? `${domainResult.tls.days_remaining} days` : domainResult.tls.not_after}</span>
                            </div>
                          </div>
                        ) : (
                          <div className={mutedCls}>Port 443 TLS not reachable.</div>
                        )}

                        {domainResult.http_headers?.available && (
                          <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                            <div className="flex justify-between">
                              <span className={mutedCls}>Server Header</span>
                              <span className="font-mono">{domainResult.http_headers.server || "Hidden"}</span>
                            </div>
                            <div className="flex flex-wrap gap-1.5 pt-1">
                              {Object.keys(domainResult.http_headers.present || {}).map((h) => (
                                <span key={h} className="px-2 py-0.5 rounded font-mono text-[11px] bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
                                  {h}
                                </span>
                              ))}
                              {(domainResult.http_headers.missing || []).map((h) => (
                                <span key={h} className="px-2 py-0.5 rounded font-mono text-[11px] bg-red-500/10 text-red-400 border border-red-500/25">
                                  Missing: {h}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>

                    {/* RDAP & CT Subdomains */}
                    <div className="app-surface rounded-lg flex flex-col">
                      <div className={`px-4 py-2.5 border-b flex items-center justify-between gap-2 ${borderCls}`}>
                        <div>
                          <span className="font-semibold">
                            Passive Subdomains <span className={`font-mono font-normal ${mutedCls}`}>({filteredSubdomains.length})</span>
                          </span>
                          {(domainResult.subdomains?.sources || []).length > 0 && (
                            <span className={`ml-2 text-[10px] font-mono ${mutedCls}`}>
                              {domainResult.subdomains.sources.join(" · ")}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-2">
                          <input
                            type="text"
                            value={subFilter}
                            onChange={(e) => setSubFilter(e.target.value)}
                            placeholder="Filter..."
                            className={`h-7 px-2 rounded-md border text-[12px] w-36 focus:outline-none ${inputCls}`}
                          />
                          {filteredSubdomains.length > 0 && (
                            <button
                              onClick={() => copyText(filteredSubdomains.join("\n"), `Copied ${filteredSubdomains.length} subdomains`)}
                              className={`h-7 px-2 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                            >
                              Copy
                            </button>
                          )}
                        </div>
                      </div>
                      <div className={`divide-y max-h-60 overflow-y-auto ${divideCls}`}>
                        {filteredSubdomains.length > 0 ? (
                          filteredSubdomains.slice(0, 80).map((sub) => (
                            <div key={sub} className={`px-4 py-2 flex items-center justify-between gap-2 text-[12px] ${rowHoverCls}`}>
                              <span className="font-mono truncate">{sub}</span>
                              <button
                                onClick={() => runDomainRecon(sub)}
                                className={`text-[11px] font-medium shrink-0 cursor-pointer ${mutedCls} hover:text-blue-400`}
                              >
                                Scan &rarr;
                              </button>
                            </div>
                          ))
                        ) : (
                          <div className={`p-4 text-[12px] ${mutedCls}`}>No subdomains indexed in crt.sh.</div>
                        )}
                      </div>
                      {domainResult.rdap?.found && (
                        <div className={`px-4 py-2.5 border-t text-[12px] flex flex-wrap gap-x-4 gap-y-1 ${borderCls} ${mutedCls}`}>
                          <span>Registrar: <strong className={isDark ? "text-zinc-200" : "text-zinc-800"}>{domainResult.rdap.registrar || domainResult.rdap.name || "N/A"}</strong></span>
                          {domainResult.rdap.created && <span>Created: <span className="font-mono">{domainResult.rdap.created.split("T")[0]}</span></span>}
                          {domainResult.rdap.expires && <span>Expires: <span className="font-mono">{domainResult.rdap.expires.split("T")[0]}</span></span>}
                        </div>
                      )}
                    </div>

                    {/* ASN / BGP Network Ownership */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                        <span className="font-semibold">ASN / BGP Network Ownership</span>
                        <span className={`text-[11px] font-mono ${mutedCls}`}>RIPEstat · ipwho.is</span>
                      </div>
                      {(domainResult.asn || []).length > 0 ? (
                        <div className={`divide-y text-[12px] ${divideCls}`}>
                          {domainResult.asn.map((a) => (
                            <div key={a.ip} className="px-4 py-2.5 space-y-1">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono font-semibold">{a.ip}</span>
                                <span className="font-mono text-blue-400">{a.asn || "—"}</span>
                              </div>
                              <div className={`flex flex-wrap gap-x-4 gap-y-0.5 ${mutedCls}`}>
                                {a.org && <span>Org: <strong className={isDark ? "text-zinc-200" : "text-zinc-800"}>{a.org}</strong></span>}
                                {a.prefix && <span>Prefix: <span className="font-mono">{a.prefix}</span></span>}
                                {a.country && <span>Geo: {[a.city, a.country].filter(Boolean).join(", ")}</span>}
                              </div>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className={`p-4 text-[12px] ${mutedCls}`}>No ASN / BGP records resolved.</div>
                      )}
                    </div>

                    {/* Disclosures (robots.txt / security.txt) & Wayback Endpoints */}
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                        <span className="font-semibold">Disclosures &amp; Historical Endpoints</span>
                        <span className={`text-[11px] font-mono ${mutedCls}`}>
                          security.txt: {domainResult.disclosures?.has_security_txt ? "Present" : "Missing"}
                        </span>
                      </div>
                      <div className="p-4 space-y-3 text-[12px] max-h-64 overflow-y-auto">
                        {(domainResult.disclosures?.robots_disallow || []).length > 0 && (
                          <div>
                            <div className={`text-[11px] font-medium mb-1.5 ${mutedCls}`}>
                              robots.txt Disallow Paths ({domainResult.disclosures.robots_disallow.length})
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {domainResult.disclosures.robots_disallow.slice(0, 18).map((path) => (
                                <span
                                  key={path}
                                  className={`px-2 py-0.5 rounded font-mono text-[11px] border ${
                                    isDark ? "bg-[#16181f] border-[#262934] text-zinc-300" : "bg-zinc-50 border-zinc-200 text-zinc-700"
                                  }`}
                                >
                                  {path}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                        {((domainResult.wayback?.interesting || []).length > 0 || (domainResult.wayback?.sample || []).length > 0) ? (
                          <div className={(domainResult.disclosures?.robots_disallow || []).length > 0 ? `pt-3 border-t ${borderCls}` : ""}>
                            <div className={`text-[11px] font-medium mb-1.5 ${mutedCls}`}>
                              Wayback Historical Endpoints ({domainResult.wayback.interesting?.length || 0} high-value / {domainResult.wayback.total_seen || 0} seen)
                            </div>
                            <div className="space-y-1">
                              {(domainResult.wayback.interesting?.length ? domainResult.wayback.interesting : domainResult.wayback.sample)
                                .slice(0, 14)
                                .map((ep) => (
                                  <div key={ep.url} className="flex items-center justify-between gap-2">
                                    <a
                                      href={ep.url}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="font-mono text-[11px] text-blue-400 hover:underline truncate"
                                    >
                                      {ep.url.replace(/^https?:\/\//, "")}
                                    </a>
                                    <span className={`font-mono text-[10px] shrink-0 ${mutedCls}`}>{ep.status}</span>
                                  </div>
                                ))}
                            </div>
                          </div>
                        ) : (
                          (domainResult.disclosures?.robots_disallow || []).length === 0 && (
                            <p className={mutedCls}>No robots.txt disallowed paths or Wayback endpoints returned.</p>
                          )
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default ReconSuite;
