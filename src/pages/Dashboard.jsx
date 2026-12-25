import React, { useEffect, useState, useContext } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { Line } from "react-chartjs-2";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Tooltip,
  Filler,
} from "chart.js";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Filler);

const SEVERITY_BADGE = {
  critical: "bg-red-500/15 text-red-400 border-red-500/25",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/25",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/25",
  low: "bg-blue-500/15 text-blue-400 border-blue-500/25",
  clean: "bg-emerald-500/15 text-emerald-400 border-emerald-500/25",
};

const Dashboard = () => {
  const navigate = useNavigate();
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [summary, setSummary] = useState(null);
  const [status, setStatus] = useState(null);
  const [profiles, setProfiles] = useState(null);
  const [tiSummary, setTiSummary] = useState(null);
  const [recentRecon, setRecentRecon] = useState([]);
  const [savedCases, setSavedCases] = useState([]);
  const [profileFilter, setProfileFilter] = useState("");

  useEffect(() => {
    const load = (url, setter) =>
      authFetch(url)
        .then((r) => r.json())
        .then(setter)
        .catch(() => {});

    load("/api/dashboard-summary", setSummary);
    load("/api/status", setStatus);
    load("/api/threat-intel/dashboard", setTiSummary);
    load("/api/profiles", setProfiles);
    authFetch("/api/osint/recent?limit=12")
      .then((r) => r.json())
      .then((d) => setRecentRecon(d.runs || []))
      .catch(() => {});
    authFetch("/api/cases?limit=12")
      .then((r) => r.json())
      .then((d) => setSavedCases(d.cases || []))
      .catch(() => {});
  }, []);

  const openCaseReport = async (caseId) => {
    try {
      const res = await authFetch(`/api/cases/${encodeURIComponent(caseId)}/report?format=html`);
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

  const totalDocs = summary?.collections
    ? Object.values(summary.collections).reduce((sum, v) => sum + (v?.count || 0), 0)
    : 0;

  const apiList = status?.apis
    ? [
        { name: "GitHub", ok: status.apis.github },
        { name: "VirusTotal", ok: status.apis.virusTotal },
        { name: "Shodan", ok: status.apis.shodan },
        { name: "OpenRouter", ok: status.apis.openRouter },
        { name: "Twitter / X", ok: status.apis.twitter },
        { name: "BreachDirectory", ok: status.apis.breachDirectory },
      ]
    : [];
  const configuredApis = apiList.filter((a) => a.ok).length;

  const filteredProfiles = (profiles?.profiles || []).filter((p) => {
    if (!profileFilter.trim()) return true;
    const q = profileFilter.trim().toLowerCase();
    return (
      (p.identifier || "").toLowerCase().includes(q) ||
      (p.usernames || []).join(" ").toLowerCase().includes(q) ||
      (p.platforms || []).join(" ").toLowerCase().includes(q)
    );
  });

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const subtleRowHover = isDark ? "hover:bg-white/[0.025]" : "hover:bg-zinc-50";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto space-y-6 pb-8">
          {/* Page Header */}
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Overview</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Workspace telemetry across reconnaissance, collected profiles, and threat intelligence.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => navigate("/intelligence")}
                className={`h-8 px-3 rounded-md border text-[13px] font-medium transition cursor-pointer ${
                  isDark
                    ? "bg-[#111217] border-[#262934] text-zinc-200 hover:bg-[#1b1e27]"
                    : "bg-white border-zinc-200 text-zinc-800 hover:bg-zinc-50"
                }`}
              >
                IOC Lookup
              </button>
              <button
                onClick={() => navigate("/node-visualization")}
                className={`h-8 px-3 rounded-md border text-[13px] font-medium transition cursor-pointer ${
                  isDark
                    ? "bg-[#111217] border-[#262934] text-zinc-200 hover:bg-[#1b1e27]"
                    : "bg-white border-zinc-200 text-zinc-800 hover:bg-zinc-50"
                }`}
              >
                Entity Graph
              </button>
              <button
                onClick={() => navigate("/recon")}
                className={`h-8 px-3 rounded-md border text-[13px] font-medium transition cursor-pointer ${
                  isDark
                    ? "bg-[#111217] border-[#262934] text-zinc-200 hover:bg-[#1b1e27]"
                    : "bg-white border-zinc-200 text-zinc-800 hover:bg-zinc-50"
                }`}
              >
                Recon
              </button>
              <button
                onClick={() => navigate("/profiler")}
                className={`h-8 px-3.5 rounded-md text-[13px] font-medium transition cursor-pointer ${
                  isDark
                    ? "bg-zinc-100 text-zinc-950 hover:bg-white"
                    : "bg-zinc-900 text-white hover:bg-zinc-800"
                }`}
              >
                New Profile
              </button>
            </div>
          </div>

          {/* Unified 4-Column Metric Bar */}
          <div className={`app-surface rounded-lg grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x ${isDark ? "divide-[#20222b]" : "divide-zinc-200"}`}>
            <div className="p-4">
              <div className={`text-[12px] font-medium ${mutedCls}`}>Collected Profiles</div>
              <div className="text-2xl font-semibold tabular-nums mt-1.5">
                {profiles?.total ?? "—"}
              </div>
              <div className={`text-[12px] mt-1 ${mutedCls}`}>
                {totalDocs.toLocaleString()} indexed records
              </div>
            </div>

            <div className="p-4">
              <div className={`text-[12px] font-medium ${mutedCls}`}>Saved Cases</div>
              <div className="text-2xl font-semibold tabular-nums mt-1.5">
                {savedCases.length}
              </div>
              <div className={`text-[12px] mt-1 truncate ${mutedCls}`}>
                {savedCases[0]?.title
                  ? `Latest: ${savedCases[0].title}`
                  : "No saved graph cases yet"}
              </div>
            </div>

            <div className="p-4">
              <div className={`text-[12px] font-medium ${mutedCls}`}>Threat Intel Lookups</div>
              <div className="text-2xl font-semibold tabular-nums mt-1.5">
                {tiSummary?.total_lookups ?? 0}
              </div>
              <div className={`text-[12px] mt-1 ${mutedCls}`}>
                {(tiSummary?.critical_count || 0) + (tiSummary?.high_count || 0) > 0 ? (
                  <span className="text-red-400">
                    {tiSummary?.critical_count || 0} critical, {tiSummary?.high_count || 0} high
                  </span>
                ) : (
                  "0 high-severity alerts"
                )}
              </div>
            </div>

            <div className="p-4">
              <div className={`text-[12px] font-medium ${mutedCls}`}>System Status</div>
              <div className="flex items-center gap-2 mt-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    status?.mongodb === false ? "bg-red-500" : "bg-emerald-500"
                  }`}
                />
                <span className="text-base font-semibold">
                  {status?.mongodb === false ? "Database Offline" : "Operational"}
                </span>
              </div>
              <div className={`text-[12px] mt-1.5 ${mutedCls}`}>
                {status ? `${configuredApis}/${apiList.length} optional API keys set` : "Checking connectors..."}
              </div>
            </div>
          </div>

          {/* Saved Investigation Cases */}
          <div className="app-surface rounded-lg">
            <div className={`px-4 py-3 border-b flex items-center justify-between ${borderCls}`}>
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold">Investigation Cases</h2>
                <span className={`text-[12px] font-mono tabular-nums ${mutedCls}`}>
                  ({savedCases.length})
                </span>
              </div>
              <button
                onClick={() => navigate("/node-visualization")}
                className={`text-[12px] font-medium cursor-pointer transition ${
                  isDark ? "text-zinc-400 hover:text-zinc-100" : "text-zinc-600 hover:text-zinc-950"
                }`}
              >
                New Graph Case &rarr;
              </button>
            </div>

            {savedCases.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[13px]">
                  <thead>
                    <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                      <th className="py-2.5 px-4">Case Title</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3">Severity</th>
                      <th className="py-2.5 px-3">Graph Size</th>
                      <th className="py-2.5 px-3">Updated</th>
                      <th className="py-2.5 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-100"}`}>
                    {savedCases.slice(0, 6).map((c) => (
                      <tr key={c.id} className={`transition ${subtleRowHover}`}>
                        <td className="py-2.5 px-4 font-medium max-w-[260px] truncate">{c.title}</td>
                        <td className={`py-2.5 px-3 text-[12px] capitalize ${mutedCls}`}>
                          {(c.status || "open").replace("_", " ")}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`inline-block px-2 py-0.5 rounded text-[11px] font-medium capitalize border ${
                              SEVERITY_BADGE[c.severity] || "bg-zinc-500/15 text-zinc-400 border-zinc-500/25"
                            }`}
                          >
                            {c.severity || "medium"}
                          </span>
                        </td>
                        <td className={`py-2.5 px-3 text-[12px] font-mono tabular-nums ${mutedCls}`}>
                          {c.node_count} nodes · {c.edge_count} links
                        </td>
                        <td className={`py-2.5 px-3 text-[12px] font-mono tabular-nums ${mutedCls}`}>
                          {c.updated_at ? new Date(c.updated_at).toLocaleDateString() : "—"}
                        </td>
                        <td className="py-2.5 px-4 text-right space-x-3 whitespace-nowrap">
                          <button
                            onClick={() => openCaseReport(c.id)}
                            className={`text-[12px] font-medium cursor-pointer ${mutedCls} hover:underline`}
                          >
                            PDF / HTML
                          </button>
                          <button
                            onClick={() => navigate(`/node-visualization?case=${encodeURIComponent(c.id)}`)}
                            className="text-[12px] font-medium text-blue-400 hover:underline cursor-pointer"
                          >
                            Resume &rarr;
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-6 flex flex-wrap items-center justify-between gap-4">
                <p className={`text-[13px] ${mutedCls}`}>
                  No saved cases yet. Pivot a target on the Entity Graph and click <strong>Save as Case</strong> to preserve your graph, analyst notes, and exportable PDF/HTML report.
                </p>
                <button
                  onClick={() => navigate("/node-visualization?seed=torvalds")}
                  className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${
                    isDark ? "border-[#262934] text-zinc-300 hover:bg-white/[0.04]" : "border-zinc-200 text-zinc-700 hover:bg-zinc-50"
                  }`}
                >
                  Start sample case (@torvalds)
                </button>
              </div>
            )}
          </div>

          {/* Recent Recon Investigations (Flows directly into Graph & Recon) */}
          <div className="app-surface rounded-lg">
            <div className={`px-4 py-3 border-b flex items-center justify-between ${borderCls}`}>
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold">Recent Recon Investigations</h2>
                <span className={`text-[12px] font-mono tabular-nums ${mutedCls}`}>
                  ({recentRecon.length})
                </span>
              </div>
              <button
                onClick={() => navigate("/node-visualization")}
                className={`text-[12px] font-medium cursor-pointer transition ${
                  isDark ? "text-zinc-400 hover:text-zinc-100" : "text-zinc-600 hover:text-zinc-950"
                }`}
              >
                Open Investigation Graph &rarr;
              </button>
            </div>

            {recentRecon.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[13px]">
                  <thead>
                    <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                      <th className="py-2.5 px-4">Target</th>
                      <th className="py-2.5 px-3">Type</th>
                      <th className="py-2.5 px-3">Findings</th>
                      <th className="py-2.5 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-100"}`}>
                    {recentRecon.slice(0, 6).map((r) => (
                      <tr key={`${r.kind}-${r.identifier}`} className={`transition ${subtleRowHover}`}>
                        <td className="py-2.5 px-4 font-mono text-[12px] font-medium">{r.target}</td>
                        <td className={`py-2.5 px-3 text-[12px] capitalize ${mutedCls}`}>{r.kind}</td>
                        <td className={`py-2.5 px-3 text-[12px] font-mono ${mutedCls}`}>{r.summary}</td>
                        <td className="py-2.5 px-4 text-right space-x-3">
                          <button
                            onClick={() => navigate(`/recon?tab=${r.kind}&q=${encodeURIComponent(r.target)}`)}
                            className={`text-[12px] font-medium cursor-pointer ${mutedCls} hover:underline`}
                          >
                            Details
                          </button>
                          <button
                            onClick={() => navigate(`/node-visualization?recon=${r.kind}&target=${encodeURIComponent(r.identifier)}`)}
                            className="text-[12px] font-medium text-blue-400 hover:underline cursor-pointer"
                          >
                            Open Graph &rarr;
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-6 flex flex-wrap items-center justify-between gap-4">
                <p className={`text-[13px] ${mutedCls}`}>
                  Start with any handle, email, or domain — ShadowHorn maps accounts, breaches, subdomains, ports, and CVEs into one live pivot graph.
                </p>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => navigate("/node-visualization?seed=torvalds")}
                    className={`h-8 px-3 rounded-md border text-[12px] font-mono cursor-pointer ${
                      isDark ? "border-[#262934] text-zinc-300 hover:bg-white/[0.04]" : "border-zinc-200 text-zinc-700 hover:bg-zinc-50"
                    }`}
                  >
                    Graph: @torvalds
                  </button>
                  <button
                    onClick={() => navigate("/node-visualization?seed=scanme.nmap.org")}
                    className={`h-8 px-3 rounded-md border text-[12px] font-mono cursor-pointer ${
                      isDark ? "border-[#262934] text-zinc-300 hover:bg-white/[0.04]" : "border-zinc-200 text-zinc-700 hover:bg-zinc-50"
                    }`}
                  >
                    Graph: scanme.nmap.org
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Primary Operational Split */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Left: Recent Threat Intel Indicators */}
            <div className="lg:col-span-7 app-surface rounded-lg flex flex-col">
              <div className={`px-4 py-3 border-b flex items-center justify-between ${borderCls}`}>
                <div>
                  <h2 className="text-[14px] font-semibold">Recent Threat Intel Lookups</h2>
                </div>
                <button
                  onClick={() => navigate("/intelligence")}
                  className={`text-[12px] font-medium cursor-pointer transition ${
                    isDark ? "text-zinc-400 hover:text-zinc-100" : "text-zinc-600 hover:text-zinc-950"
                  }`}
                >
                  View all &rarr;
                </button>
              </div>

              {tiSummary?.recent?.length > 0 ? (
                <div className="overflow-x-auto flex-1">
                  <table className="w-full text-left text-[13px]">
                    <thead>
                      <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                        <th className="py-2.5 px-4">Indicator</th>
                        <th className="py-2.5 px-3">Type</th>
                        <th className="py-2.5 px-3 text-right">Score</th>
                        <th className="py-2.5 px-4 text-right">Severity</th>
                      </tr>
                    </thead>
                    <tbody className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-100"}`}>
                      {tiSummary.recent.slice(0, 7).map((item, idx) => {
                        const sev = (item.threat_score?.severity || "clean").toLowerCase();
                        return (
                          <tr
                            key={idx}
                            onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(item.ioc)}`)}
                            className={`cursor-pointer transition ${subtleRowHover}`}
                          >
                            <td className="py-2.5 px-4 font-mono text-[12px] max-w-[260px] truncate">
                              {item.ioc}
                            </td>
                            <td className={`py-2.5 px-3 text-[12px] uppercase font-mono ${mutedCls}`}>
                              {item.ioc_type || "ioc"}
                            </td>
                            <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[12px]">
                              {item.threat_score?.score ?? "—"}
                            </td>
                            <td className="py-2.5 px-4 text-right">
                              <span
                                className={`inline-block px-2 py-0.5 rounded text-[11px] font-medium capitalize border ${
                                  SEVERITY_BADGE[sev] || "bg-zinc-500/15 text-zinc-400 border-zinc-500/25"
                                }`}
                              >
                                {sev}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-8 text-center flex-1 flex flex-col items-center justify-center">
                  <p className={`text-[13px] ${mutedCls}`}>No IOC lookups recorded yet.</p>
                  <button
                    onClick={() => navigate("/intelligence?ioc=CVE-2021-44228")}
                    className={`mt-3 h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer transition ${
                      isDark
                        ? "border-[#262934] text-zinc-300 hover:bg-white/[0.04]"
                        : "border-zinc-200 text-zinc-700 hover:bg-zinc-50"
                    }`}
                  >
                    Run sample CVE lookup
                  </button>
                </div>
              )}
            </div>

            {/* Right: Activity Trend + Sources */}
            <div className="lg:col-span-5 space-y-5">
              {/* 14-day Trend */}
              <div className="app-surface rounded-lg p-4">
                <div className="flex items-center justify-between mb-3">
                  <h2 className="text-[14px] font-semibold">Collection Activity</h2>
                  <span className={`text-[11px] font-mono ${mutedCls}`}>Last 14 days</span>
                </div>
                <TrendSparkline typeKey="Correlation" isDark={isDark} />
              </div>

              {/* Collections & Connectors */}
              <div className="app-surface rounded-lg">
                <div className={`px-4 py-3 border-b flex items-center justify-between ${borderCls}`}>
                  <h2 className="text-[14px] font-semibold">Collections &amp; Connectors</h2>
                  <button
                    onClick={() => navigate("/settings")}
                    className={`text-[12px] font-medium cursor-pointer transition ${
                      isDark ? "text-zinc-400 hover:text-zinc-100" : "text-zinc-600 hover:text-zinc-950"
                    }`}
                  >
                    Configure
                  </button>
                </div>

                <div className="p-4 space-y-4">
                  {/* Mongo collections */}
                  <div className="space-y-1.5 text-[13px]">
                    {summary?.collections ? (
                      Object.entries(summary.collections).map(([k, v]) => (
                        <div key={k} className="flex items-center justify-between py-0.5">
                          <span>{k}</span>
                          <div className="flex items-center gap-3">
                            <span className={`text-[12px] font-mono truncate max-w-[120px] ${mutedCls}`}>
                              {v.last?.identifier || "—"}
                            </span>
                            <span className="font-mono tabular-nums text-[12px] w-8 text-right">
                              {v.count}
                            </span>
                          </div>
                        </div>
                      ))
                    ) : (
                      <div className={`text-[12px] ${mutedCls}`}>Loading collections...</div>
                    )}
                  </div>

                  {/* Connector health dots */}
                  {apiList.length > 0 && (
                    <div className={`pt-3 border-t flex flex-wrap gap-x-4 gap-y-1.5 ${borderCls}`}>
                      {apiList.map((api) => (
                        <div key={api.name} className="flex items-center gap-1.5 text-[12px]">
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              api.ok ? "bg-emerald-500" : isDark ? "bg-zinc-700" : "bg-zinc-300"
                            }`}
                          />
                          <span className={api.ok ? "" : mutedCls}>{api.name}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Collected Profiles Table */}
          <div className="app-surface rounded-lg">
            <div className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-3 ${borderCls}`}>
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold">Collected Profiles</h2>
                <span className={`text-[12px] font-mono tabular-nums ${mutedCls}`}>
                  ({filteredProfiles.length})
                </span>
              </div>
              <input
                type="text"
                value={profileFilter}
                onChange={(e) => setProfileFilter(e.target.value)}
                placeholder="Filter profiles..."
                className={`h-8 px-2.5 rounded-md border text-[12px] w-56 focus:outline-none ${
                  isDark
                    ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
                    : "bg-zinc-50 border-zinc-200 text-zinc-900 placeholder-zinc-400 focus:border-zinc-400"
                }`}
              />
            </div>

            {filteredProfiles.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[13px]">
                  <thead>
                    <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                      <th className="py-2.5 px-4">Identifier</th>
                      <th className="py-2.5 px-3">Handles</th>
                      <th className="py-2.5 px-3">Platforms</th>
                      <th className="py-2.5 px-3">Last Collected</th>
                      <th className="py-2.5 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-100"}`}>
                    {filteredProfiles.slice(0, 12).map((p) => (
                      <tr key={p.identifier} className={`transition ${subtleRowHover}`}>
                        <td className="py-2.5 px-4 font-mono text-[12px] font-medium">{p.identifier}</td>
                        <td className={`py-2.5 px-3 text-[12px] ${mutedCls}`}>
                          {(p.usernames && p.usernames.join(", ")) || "—"}
                        </td>
                        <td className="py-2.5 px-3 text-[12px]">
                          <div className="flex flex-wrap gap-1">
                            {(p.platforms || []).map((plat) => (
                              <span
                                key={plat}
                                className={`px-1.5 py-0.5 rounded text-[11px] border ${
                                  isDark
                                    ? "bg-[#16181f] border-[#262934] text-zinc-300"
                                    : "bg-zinc-50 border-zinc-200 text-zinc-700"
                                }`}
                              >
                                {plat}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className={`py-2.5 px-3 text-[12px] font-mono tabular-nums ${mutedCls}`}>
                          {p.last_collected ? new Date(p.last_collected).toLocaleDateString() : "—"}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            onClick={() => navigate(`/recon?tab=username&q=${encodeURIComponent(p.identifier)}`)}
                            className={`text-[12px] font-medium cursor-pointer transition ${
                              isDark ? "text-zinc-400 hover:text-white" : "text-zinc-600 hover:text-zinc-950"
                            }`}
                          >
                            Pivot &rarr;
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-8 text-center">
                <p className={`text-[13px] ${mutedCls}`}>
                  No collected profiles yet. Start a scan in{" "}
                  <button
                    onClick={() => navigate("/recon")}
                    className="underline cursor-pointer hover:text-zinc-200"
                  >
                    Recon
                  </button>{" "}
                  or{" "}
                  <button
                    onClick={() => navigate("/datacollection")}
                    className="underline cursor-pointer hover:text-zinc-200"
                  >
                    Collection
                  </button>
                  .
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

const TrendSparkline = ({ typeKey = "Correlation", isDark }) => {
  const [trend, setTrend] = useState(null);

  useEffect(() => {
    authFetch("/api/trends?days=14")
      .then((res) => res.json())
      .then((data) => {
        if (data && data.dates && data.counts) {
          setTrend({
            labels: data.dates,
            values: data.counts[typeKey] || Array(data.dates.length).fill(0),
          });
        }
      })
      .catch(() => {});
  }, [typeKey]);

  if (!trend) return <div className="h-[72px] flex items-center text-[12px] text-zinc-500">Loading trend...</div>;

  const chartData = {
    labels: trend.labels,
    datasets: [
      {
        label: typeKey,
        data: trend.values,
        borderColor: isDark ? "#a1a1aa" : "#18181b",
        backgroundColor: isDark ? "rgba(161, 161, 170, 0.08)" : "rgba(24, 24, 27, 0.06)",
        fill: true,
        tension: 0.3,
        pointRadius: 0,
        pointHoverRadius: 3,
        borderWidth: 1.5,
      },
    ],
  };

  const opts = {
    plugins: { legend: { display: false } },
    scales: { x: { display: false }, y: { display: false, beginAtZero: true } },
    maintainAspectRatio: false,
  };

  return (
    <div style={{ height: 72 }}>
      <Line data={chartData} options={opts} />
    </div>
  );
};

export default Dashboard;
