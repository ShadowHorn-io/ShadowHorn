import React, { useState, useEffect, useContext, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const RISK_BADGE = {
  CRITICAL: "bg-red-500/15 text-red-400 border-red-500/30",
  HIGH: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  MEDIUM: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  LOW: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  CLEAN: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
};

const SEV_BADGE = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  low: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  info: "bg-zinc-500/15 text-zinc-400 border-zinc-500/30",
};

const UnifiedProfiler = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [targetInput, setTargetInput] = useState("");
  const [hintInput, setHintInput] = useState("");
  const [running, setRunning] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState("");

  const [savedProfiles, setSavedProfiles] = useState([]);
  const [listSearch, setListSearch] = useState("");
  const [activeProfile, setActiveProfile] = useState(null);
  const [apiStatus, setApiStatus] = useState(null);
  const [promoting, setPromoting] = useState(false);

  const loadProfilesList = useCallback((q = "") => {
    const qs = q.trim() ? `?q=${encodeURIComponent(q.trim())}` : "";
    authFetch(`/api/profiler/profiles${qs}`)
      .then((r) => r.json())
      .then((d) => setSavedProfiles(d.profiles || []))
      .catch(() => {});
  }, []);

  const loadProfileById = useCallback(async (id) => {
    setError("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (res.ok && data.profile) {
        setActiveProfile(data.profile);
        setSearchParams({ id }, { replace: true });
      }
    } catch {
      setError("Failed to load saved profile");
    }
  }, [setSearchParams]);

  useEffect(() => {
    loadProfilesList();
    authFetch("/api/status")
      .then((r) => r.json())
      .then(setApiStatus)
      .catch(() => {});
  }, [loadProfilesList]);

  useEffect(() => {
    const pid = searchParams.get("id");
    if (pid && activeProfile?.id !== pid) {
      loadProfileById(pid);
    }
  }, [searchParams, activeProfile?.id, loadProfileById]);

  useEffect(() => {
    if (!running) return;
    setElapsed(0);
    const id = setInterval(() => setElapsed((e) => +(e + 0.1).toFixed(1)), 100);
    return () => clearInterval(id);
  }, [running]);

  const runProfile = async (overrideTarget) => {
    const tgt = (overrideTarget ?? targetInput).trim();
    if (!tgt) return;
    setTargetInput(tgt);
    setRunning(true);
    setError("");
    try {
      const res = await authFetch("/api/profiler/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: tgt, secondary_hint: hintInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Profile build failed");
      } else {
        setActiveProfile(data.profile);
        setSearchParams({ id: data.profile.id }, { replace: true });
        loadProfilesList(listSearch);
      }
    } catch {
      setError("Unable to reach backend profiler engine");
    } finally {
      setRunning(false);
    }
  };

  const openInGraphCase = async () => {
    if (!activeProfile) return;
    setPromoting(true);
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}/create-case`, {
        method: "POST",
      });
      const data = await res.json();
      if (res.ok && data.case?.id) {
        navigate(`/node-visualization?case=${encodeURIComponent(data.case.id)}`);
      } else {
        setError(data.error || "Could not create graph case");
      }
    } catch {
      setError("Unable to open graph case");
    } finally {
      setPromoting(false);
    }
  };

  const openHtmlDossier = async () => {
    if (!activeProfile) return;
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}/report`);
      if (!res.ok) return;
      const htmlText = await res.text();
      const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      // ignore
    }
  };

  const deleteActiveProfile = async () => {
    if (!activeProfile) return;
    if (!window.confirm(`Delete saved profile for "${activeProfile.target}"?`)) return;
    const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}`, { method: "DELETE" });
    if (res.ok) {
      setActiveProfile(null);
      setSearchParams({}, { replace: true });
      loadProfilesList(listSearch);
    }
  };

  const downloadJson = () => {
    if (!activeProfile) return;
    const blob = new Blob([JSON.stringify(activeProfile, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowhorn_profile_${activeProfile.target}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeKeyNames = apiStatus?.apis
    ? Object.entries(apiStatus.apis)
        .filter(([, ok]) => !!ok)
        .map(([k]) => k)
    : [];

  const corr = activeProfile?.correlation || {};
  const ent = corr.entities || {};
  const srcMode = corr.sources_mode || {};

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

        <div className="max-w-[1360px] w-full mx-auto space-y-5 pb-10">
          {/* Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Unified Target Profiler</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Enter one target to run automated cross-domain collection, correlation, risk scoring, and dossier generation.
              </p>
            </div>
            <div className="flex items-center gap-2 text-[12px]">
              <span className={`px-2.5 py-1 rounded-md border font-mono text-[11px] ${borderCls} ${mutedCls}`}>
                {activeKeyNames.length > 0
                  ? `Hybrid Mode · Keyless + ${activeKeyNames.length} API key(s)`
                  : "Keyless Mode · 15 Free Feeds Active"}
              </span>
              <button
                onClick={() => navigate("/settings")}
                className={`h-7 px-2.5 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}
              >
                API Keys
              </button>
            </div>
          </div>

          {/* Target Input Bar */}
          <div className="app-surface rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runProfile()}
                placeholder="Primary target: @username, email, domain, or public IP..."
                className={`flex-[2] min-w-[240px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
              />
              <input
                type="text"
                value={hintInput}
                onChange={(e) => setHintInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runProfile()}
                placeholder="Optional 2nd clue (email or domain)..."
                className={`flex-1 min-w-[200px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
              />
              <button
                onClick={() => runProfile()}
                disabled={running || !targetInput.trim()}
                className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition shrink-0 ${primaryBtnCls}`}
              >
                {running ? "Profiling..." : "Build Unified Profile"}
              </button>
            </div>
            <div className={`flex flex-wrap items-center gap-2 text-[12px] ${mutedCls}`}>
              <span>Examples:</span>
              {["torvalds", "torvalds@linux-foundation.org", "nmap.org"].map((s) => (
                <button
                  key={s}
                  onClick={() => runProfile(s)}
                  disabled={running}
                  className={`font-mono hover:underline cursor-pointer ${isDark ? "text-zinc-300" : "text-zinc-700"}`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          {running && (
            <div className="app-surface rounded-lg overflow-hidden">
              <div className="h-[2px] progress-indeterminate" />
              <div className="px-4 py-3 flex items-center justify-between text-[13px]">
                <span>
                  Running multi-stage profiling, cross-domain pivoting, and correlation for{" "}
                  <span className="font-mono font-medium">{targetInput}</span>...
                </span>
                <span className="font-mono tabular-nums text-[12px] text-zinc-500">{elapsed.toFixed(1)}s</span>
              </div>
            </div>
          )}

          {error && (
            <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">
              {error}
            </div>
          )}

          {/* Main Split: Left Saved Profiles Index | Right Unified Dossier */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Saved Profiles Directory */}
            <div className="lg:col-span-4 app-surface rounded-lg overflow-hidden">
              <div className={`px-3.5 py-2.5 border-b flex items-center justify-between gap-2 ${borderCls}`}>
                <span className="text-[13px] font-semibold">
                  Saved Profiles <span className={`font-mono font-normal ${mutedCls}`}>({savedProfiles.length})</span>
                </span>
                <input
                  type="text"
                  value={listSearch}
                  onChange={(e) => {
                    setListSearch(e.target.value);
                    loadProfilesList(e.target.value);
                  }}
                  placeholder="Search..."
                  className={`h-7 px-2 rounded-md border text-[12px] w-32 focus:outline-none ${inputCls}`}
                />
              </div>
              <div className={`divide-y max-h-[640px] overflow-y-auto ${divideCls}`}>
                {savedProfiles.length > 0 ? (
                  savedProfiles.map((p) => {
                    const selected = activeProfile?.id === p.id;
                    const rl = p.correlation?.risk_level || "CLEAN";
                    const rs = p.correlation?.risk_score ?? 0;
                    return (
                      <button
                        key={p.id}
                        onClick={() => loadProfileById(p.id)}
                        className={`w-full px-3.5 py-2.5 text-left transition cursor-pointer ${
                          selected
                            ? isDark
                              ? "bg-white/[0.07]"
                              : "bg-zinc-100"
                            : rowHoverCls
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[12px] font-medium truncate">{p.target}</span>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono border shrink-0 ${RISK_BADGE[rl] || RISK_BADGE.LOW}`}>
                            {rl} {rs}
                          </span>
                        </div>
                        <div className={`flex items-center justify-between gap-2 text-[11px] mt-1 ${mutedCls}`}>
                          <span className="capitalize">{p.target_type} · {p.graph?.node_count || 0} nodes</span>
                          <span className="font-mono">{(p.created_at || "").slice(0, 10)}</span>
                        </div>
                      </button>
                    );
                  })
                ) : (
                  <div className={`p-6 text-center text-[12px] ${mutedCls}`}>
                    No unified profiles built yet. Enter any target above to create your first correlated dossier.
                  </div>
                )}
              </div>
            </div>

            {/* Active Unified Dossier */}
            <div className="lg:col-span-8 space-y-4">
              {activeProfile ? (
                <>
                  {/* Executive Dossier Header */}
                  <div className="app-surface rounded-lg p-4 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="font-mono text-lg font-semibold">{activeProfile.target}</h2>
                          <span className={`px-2 py-0.5 rounded text-[11px] font-mono uppercase border ${borderCls} ${mutedCls}`}>
                            {activeProfile.target_type}
                          </span>
                          <span className={`px-2 py-0.5 rounded text-[11px] font-medium border ${RISK_BADGE[corr.risk_level] || RISK_BADGE.LOW}`}>
                            {corr.risk_level} · {corr.risk_score}/100
                          </span>
                        </div>
                        <p className={`text-[12px] mt-1 ${mutedCls}`}>
                          Completed in {activeProfile.elapsed_seconds}s &bull;{" "}
                          {srcMode.api_keys_active?.length
                            ? `Enriched with: ${srcMode.api_keys_active.join(", ")}`
                            : "Keyless mode (add optional keys in Settings for VirusTotal/Shodan/AI brief)"}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          onClick={openInGraphCase}
                          disabled={promoting}
                          className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                        >
                          {promoting ? "Opening..." : "Open in Graph Case →"}
                        </button>
                        <button onClick={openHtmlDossier} className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                          PDF / HTML
                        </button>
                        <button onClick={downloadJson} className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                          JSON
                        </button>
                        <button
                          onClick={deleteActiveProfile}
                          className="h-8 px-2 rounded-md border border-red-500/25 text-red-400 hover:bg-red-500/10 text-[12px] cursor-pointer"
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* 5-Column Divided KPI Bar */}
                  <div className={`app-surface rounded-lg grid grid-cols-2 sm:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x ${divideCls}`}>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Risk Score</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">{corr.risk_score ?? 0}/100</div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Accounts</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">{ent.accounts_total || 0}</div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Domains / IPs</div>
                      <div className="text-xl font-semibold tabular-nums mt-1">
                        {(ent.domains || []).length} / {(ent.ips || []).length}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Ports / CVEs</div>
                      <div className={`text-xl font-semibold tabular-nums mt-1 ${(ent.cves_total || 0) > 0 ? "text-red-400" : ""}`}>
                        {(ent.open_ports || []).length} / {ent.cves_total || 0}
                      </div>
                    </div>
                    <div className="p-3.5">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Breaches</div>
                      <div className={`text-xl font-semibold tabular-nums mt-1 ${(ent.breaches || []).length > 0 ? "text-orange-400" : ""}`}>
                        {(ent.breaches || []).length}
                      </div>
                    </div>
                  </div>

                  {/* Optional AI Executive Assessment (when OpenRouter configured) */}
                  {activeProfile.ai_assessment && (
                    <div className="app-surface rounded-lg p-4 space-y-1.5">
                      <div className="text-[12px] font-semibold">AI Analyst Assessment (OpenRouter)</div>
                      <p className={`text-[13px] leading-relaxed ${mutedCls}`}>{activeProfile.ai_assessment}</p>
                    </div>
                  )}

                  {/* Risk Findings & Recommendations */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[13px]">
                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Correlated Risk Findings ({(corr.risk_factors || []).length})
                      </div>
                      <div className={`divide-y ${divideCls}`}>
                        {(corr.risk_factors || []).length > 0 ? (
                          corr.risk_factors.map((rf, i) => (
                            <div key={i} className="p-3.5 space-y-1">
                              <div className="flex items-center gap-2">
                                <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase border ${SEV_BADGE[rf.severity] || SEV_BADGE.info}`}>
                                  {rf.severity}
                                </span>
                                <span className="font-medium text-[12px]">{rf.title}</span>
                              </div>
                              <p className={`text-[12px] ${mutedCls}`}>{rf.detail}</p>
                            </div>
                          ))
                        ) : (
                          <div className={`p-4 text-[12px] ${mutedCls}`}>No elevated exposures detected.</div>
                        )}
                      </div>
                    </div>

                    <div className="app-surface rounded-lg">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Recommended Actions &amp; Stages
                      </div>
                      <div className="p-4 space-y-4 text-[12px]">
                        <ul className="list-disc pl-4 space-y-1.5">
                          {(corr.recommendations || []).map((rec, i) => (
                            <li key={i} className="leading-relaxed">{rec}</li>
                          ))}
                        </ul>
                        {(activeProfile.stages || []).length > 0 && (
                          <div className={`pt-3 border-t space-y-1.5 ${borderCls}`}>
                            <div className={`text-[11px] font-medium ${mutedCls}`}>Execution Pipeline</div>
                            {activeProfile.stages.map((st, idx) => (
                              <div key={idx} className="flex items-center justify-between gap-2">
                                <span className="truncate">
                                  <strong>{st.stage}</strong> <span className={`font-mono ${mutedCls}`}>({st.target})</span>
                                </span>
                                <span className={`font-mono text-[11px] shrink-0 ${mutedCls}`}>{st.summary}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Correlated Entity Summary */}
                  <div className="app-surface rounded-lg">
                    <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                      Correlated Entities &amp; Attack Surface
                    </div>
                    <div className={`divide-y text-[12px] ${divideCls}`}>
                      {[
                        ["Handles", ent.handles],
                        ["Names", ent.names],
                        ["Locations", ent.locations],
                        ["Emails", ent.emails],
                        ["Domains", ent.domains],
                        ["IP Addresses", ent.ips],
                        ["Open Ports", (ent.open_ports || []).map((p) => `TCP/${p}`)],
                        ["Technologies", ent.technologies],
                        ["Breaches", ent.breaches],
                        ["CISA KEV CVEs", ent.kev_cves],
                        ["Associated CVEs", (ent.cves || []).slice(0, 18)],
                      ]
                        .filter(([, arr]) => Array.isArray(arr) && arr.length > 0)
                        .map(([label, arr]) => (
                          <div key={label} className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-start gap-2">
                            <span className={`w-36 shrink-0 font-medium ${mutedCls}`}>{label}</span>
                            <div className="flex flex-wrap gap-1.5">
                              {arr.map((item) => (
                                <span
                                  key={item}
                                  className={`px-2 py-0.5 rounded font-mono text-[11px] border ${
                                    label.includes("CVE") || label === "Breaches"
                                      ? "bg-red-500/10 text-red-400 border-red-500/25"
                                      : isDark
                                      ? "bg-[#16181f] border-[#262934] text-zinc-200"
                                      : "bg-zinc-50 border-zinc-200 text-zinc-800"
                                  }`}
                                >
                                  {item}
                                </span>
                              ))}
                            </div>
                          </div>
                        ))}
                    </div>
                  </div>

                  {/* Discovered Accounts Table */}
                  {(corr.accounts || []).length > 0 && (
                    <div className="app-surface rounded-lg overflow-hidden">
                      <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                        Discovered Accounts ({corr.accounts.length})
                      </div>
                      <div className="overflow-x-auto max-h-72 overflow-y-auto">
                        <table className="w-full text-left text-[12px]">
                          <thead>
                            <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                              <th className="py-2 px-4">Platform</th>
                              <th className="py-2 px-3">Category</th>
                              <th className="py-2 px-3">Details</th>
                              <th className="py-2 px-4">URL</th>
                            </tr>
                          </thead>
                          <tbody className={`divide-y ${divideCls}`}>
                            {corr.accounts.map((a, i) => (
                              <tr key={`${a.site}-${i}`} className={rowHoverCls}>
                                <td className="py-2 px-4 font-medium whitespace-nowrap">{a.site}</td>
                                <td className={`py-2 px-3 ${mutedCls}`}>{a.category}</td>
                                <td className={`py-2 px-3 max-w-[200px] truncate ${mutedCls}`}>{a.display_name || a.bio || "—"}</td>
                                <td className="py-2 px-4 max-w-[240px] truncate">
                                  <a href={a.url} target="_blank" rel="noopener noreferrer" className="font-mono text-blue-400 hover:underline">
                                    {(a.url || "").replace(/^https?:\/\//, "")}
                                  </a>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div className="app-surface rounded-lg p-10 text-center space-y-2">
                  <h2 className="text-[15px] font-semibold">Single-Target Unified Profiling</h2>
                  <p className={`text-[13px] max-w-lg mx-auto leading-relaxed ${mutedCls}`}>
                    Enter any username, email, domain, or IP above. ShadowHorn automatically chains keyless reconnaissance + any API keys configured in Settings, correlates every entity into one scored dossier, and lets you promote it into a live Entity Graph Case or printable PDF/HTML report.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default UnifiedProfiler;
