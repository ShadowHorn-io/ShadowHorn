import React, { useEffect, useState, useContext } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import cyberSecurityIcon from "../assets/icons/cyber-security.png";
import { Line } from "react-chartjs-2";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Tooltip,
  Legend,
} from "chart.js";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend);

const StatusDot = ({ label, ok, isDark }) => (
  <div
    className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-lg border text-[11px] font-mono ${
      ok
        ? isDark
          ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
          : "bg-emerald-50 border-emerald-200 text-emerald-700"
        : isDark
        ? "bg-slate-900/70 border-slate-800 text-slate-500"
        : "bg-slate-100 border-slate-200 text-slate-500"
    }`}
    title={ok ? `${label}: Configured / Online` : `${label}: Optional key not set`}
  >
    <span className={`w-1.5 h-1.5 rounded-full ${ok ? "bg-emerald-400" : "bg-slate-500"}`} />
    <span>{label}</span>
  </div>
);

function resolveHeroRoute(raw) {
  const cleaned = (raw || "")
    .trim()
    .replace(/^hxxps/i, "https")
    .replace(/^hxxp/i, "http")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".");
  if (!cleaned) return null;
  if (/^CVE-\d{4}-\d{4,}$/i.test(cleaned)) return `/intelligence?ioc=${encodeURIComponent(cleaned.toUpperCase())}`;
  if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(cleaned)) return `/intelligence?ioc=${encodeURIComponent(cleaned)}`;
  if (/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(cleaned)) {
    return `/intelligence?ioc=${encodeURIComponent(cleaned)}`;
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleaned)) return `/recon?tab=email&q=${encodeURIComponent(cleaned)}`;
  if (/^https?:\/\//i.test(cleaned) || /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(cleaned)) {
    return `/recon?tab=domain&q=${encodeURIComponent(cleaned)}`;
  }
  return `/recon?tab=username&q=${encodeURIComponent(cleaned.replace(/^@/, ""))}`;
}

const Dashboard = () => {
  const navigate = useNavigate();
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const [summary, setSummary] = useState(null);
  const [status, setStatus] = useState(null);
  const [profiles, setProfiles] = useState(null);
  const [profilesOpen, setProfilesOpen] = useState(false);
  const [tiSummary, setTiSummary] = useState(null);
  const [heroTarget, setHeroTarget] = useState("");

  useEffect(() => {
    const safeJson = (url, setter) =>
      authFetch(url)
        .then((r) => r.json())
        .then(setter)
        .catch((e) => console.error(e));

    safeJson("/api/dashboard-summary", setSummary);
    safeJson("/api/status", setStatus);
    safeJson("/api/threat-intel/dashboard", setTiSummary);
    safeJson("/api/profiles", setProfiles);
  }, []);

  const launchHeroTarget = (e) => {
    e.preventDefault();
    const dest = resolveHeroRoute(heroTarget);
    if (dest) navigate(dest);
  };

  const totalCollected = summary?.collections
    ? Object.values(summary.collections).reduce((acc, v) => acc + (v?.count || 0), 0)
    : 0;

  return (
    <div className={`flex h-screen overflow-hidden ${isDark ? "sh-canvas text-slate-100" : "sh-canvas-light text-slate-900"}`}>
      <Sidebar />
      <div className="flex-1 flex flex-col p-6 overflow-auto relative min-h-0">
        <Topbar />

        {/* Executive Operations Hero */}
        <div className="sh-panel rounded-2xl p-6 mb-6 relative overflow-hidden">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
            <div className="space-y-1.5 max-w-2xl">
              <div className="flex items-center gap-2">
                <span className={`px-2 py-0.5 rounded-md text-[10px] font-mono font-bold uppercase tracking-wider border ${isDark ? "bg-cyan-500/10 border-cyan-500/30 text-cyan-300" : "bg-blue-50 border-blue-200 text-blue-700"}`}>
                  Command Center
                </span>
                <span className={`text-[11px] font-mono ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                  Zero-Key OSINT &bull; Attack Surface &bull; Threat Intel
                </span>
              </div>
              <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight">
                ShadowHorn Intelligence Operations
              </h1>
              <p className={`text-sm ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                Investigate usernames across 126+ platforms, probe emails &amp; domains, enrich IOCs with CISA KEV &amp; EPSS, and pivot live entity graphs.
              </p>
            </div>

            {/* Instant Target Launcher */}
            <form onSubmit={launchHeroTarget} className="w-full lg:w-[440px] shrink-0 space-y-2">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={heroTarget}
                  onChange={(e) => setHeroTarget(e.target.value)}
                  placeholder="Enter @handle, email, domain, IP, or CVE..."
                  className={`flex-1 px-3.5 py-2.5 rounded-xl border text-xs font-mono focus:outline-none transition ${
                    isDark
                      ? "bg-[#060a16]/90 border-slate-700/80 text-white placeholder-slate-500 focus:border-cyan-400"
                      : "bg-slate-50 border-slate-300 text-slate-900 placeholder-slate-400 focus:border-blue-500"
                  }`}
                />
                <button
                  type="submit"
                  disabled={!heroTarget.trim()}
                  className="px-4 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white text-xs font-semibold disabled:opacity-45 transition shadow-lg shadow-blue-600/20 cursor-pointer shrink-0"
                >
                  Investigate &rarr;
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className={isDark ? "text-slate-500" : "text-slate-500"}>Quick test:</span>
                {[
                  { label: "@torvalds", route: "/recon?tab=username&q=torvalds" },
                  { label: "scanme.nmap.org", route: "/recon?tab=domain&q=scanme.nmap.org" },
                  { label: "CVE-2021-44228", route: "/intelligence?ioc=CVE-2021-44228" },
                ].map((q) => (
                  <button
                    key={q.label}
                    type="button"
                    onClick={() => navigate(q.route)}
                    className={`px-2 py-0.5 rounded-md font-mono border transition cursor-pointer ${
                      isDark
                        ? "bg-white/[0.04] border-slate-800 text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300"
                        : "bg-slate-100 border-slate-200 text-slate-700 hover:border-blue-400"
                    }`}
                  >
                    {q.label}
                  </button>
                ))}
              </div>
            </form>
          </div>

          {/* Compact Connector Telemetry Strip */}
          {status && (
            <div className={`mt-5 pt-4 border-t flex flex-wrap items-center justify-between gap-2 ${isDark ? "border-slate-800/80" : "border-slate-200"}`}>
              <span className={`text-[11px] uppercase tracking-wider font-semibold ${isDark ? "text-slate-500" : "text-slate-500"}`}>
                Connector Telemetry
              </span>
              <div className="flex flex-wrap gap-1.5">
                <StatusDot label="MongoDB" ok={status.mongodb} isDark={isDark} />
                <StatusDot label="GitHub" ok={status.apis?.github} isDark={isDark} />
                <StatusDot label="VirusTotal" ok={status.apis?.virusTotal} isDark={isDark} />
                <StatusDot label="Shodan" ok={status.apis?.shodan} isDark={isDark} />
                <StatusDot label="OpenRouter" ok={status.apis?.openRouter} isDark={isDark} />
                <StatusDot label="Twitter" ok={status.apis?.twitter} isDark={isDark} />
                <StatusDot label="BreachDir" ok={status.apis?.breachDirectory} isDark={isDark} />
              </div>
            </div>
          )}
        </div>

        {/* 4 Core Capability Pillars */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
          {[
            {
              title: "Username Hunter",
              subtitle: "126+ platforms • API-verified • Bio & email pivots",
              badge: "KEYLESS",
              to: "/recon?tab=username",
              iconBg: "bg-blue-500/15 text-blue-400 border-blue-500/30",
              icon: (
                <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2" />
                  <circle cx="12" cy="7" r="4" />
                </svg>
              ),
            },
            {
              title: "Email Intelligence",
              subtitle: "DNS MX/SPF/DMARC, Gravatar, PGP, Breaches & Stealers",
              badge: "7 PROBES",
              to: "/recon?tab=email",
              iconBg: "bg-pink-500/15 text-pink-400 border-pink-500/30",
              icon: (
                <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <rect x="2" y="4" width="20" height="16" rx="2" />
                  <path strokeLinecap="round" strokeLinejoin="round" d="M22 6l-10 7L2 6" />
                </svg>
              ),
            },
            {
              title: "Domain & Infra Recon",
              subtitle: "crt.sh subdomains, RDAP, InternetDB ports, TLS & Headers",
              badge: "SURFACE",
              to: "/recon?tab=domain",
              iconBg: "bg-purple-500/15 text-purple-400 border-purple-500/30",
              icon: (
                <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="2" y1="12" x2="22" y2="12" />
                  <path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z" />
                </svg>
              ),
            },
            {
              title: "Bulk IOC & STIX 2.1",
              subtitle: "Refang raw logs, CISA KEV, FIRST EPSS & STIX/CSV export",
              badge: "SOC / CTI",
              to: "/intelligence?tab=bulk",
              iconBg: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
              icon: (
                <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
              ),
            },
          ].map((item) => (
            <button
              key={item.title}
              onClick={() => navigate(item.to)}
              className="sh-panel group text-left p-4 rounded-2xl transition-all duration-200 hover:-translate-y-0.5 hover:border-cyan-500/40 cursor-pointer flex flex-col justify-between gap-3"
            >
              <div className="flex items-start justify-between gap-2">
                <div className={`w-10 h-10 rounded-xl border flex items-center justify-center ${item.iconBg}`}>
                  {item.icon}
                </div>
                <span
                  className={`px-2 py-0.5 rounded-md font-mono text-[10px] font-bold border ${
                    isDark
                      ? "bg-white/[0.04] border-slate-700/80 text-slate-300"
                      : "bg-slate-100 border-slate-200 text-slate-600"
                  }`}
                >
                  {item.badge}
                </span>
              </div>
              <div>
                <div className="flex items-center justify-between gap-1">
                  <span className="font-display font-bold text-sm group-hover:text-cyan-400 transition">
                    {item.title}
                  </span>
                  <span className="text-xs opacity-50 group-hover:opacity-100 group-hover:translate-x-0.5 transition">&rarr;</span>
                </div>
                <p className={`text-xs mt-1 leading-relaxed ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                  {item.subtitle}
                </p>
              </div>
            </button>
          ))}
        </div>

        {/* Analytics & Collection Metrics */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-5 mb-6">
          <div className="sh-panel rounded-2xl p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between">
                <h3 className={`text-xs uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                  Total Correlations
                </h3>
                <span className="text-[11px] font-mono text-cyan-400">14d trend</span>
              </div>
              <p className="font-display text-3xl font-bold mt-1.5">
                {summary?.correlation?.count ?? "—"}
              </p>
              <p className={`text-xs mt-1 truncate ${isDark ? "text-slate-500" : "text-slate-500"}`}>
                Last: <span className="font-mono">{summary?.correlation?.last?.identifier ?? "None yet"}</span>
              </p>
            </div>
            <div className="mt-4">
              <TrendSmall typeKey="Correlation" />
            </div>
          </div>

          <div className="sh-panel rounded-2xl p-5">
            <h3 className={`text-xs uppercase tracking-wider font-semibold mb-3 ${isDark ? "text-slate-400" : "text-slate-500"}`}>
              Latest Collected (By Source)
            </h3>
            <div className="text-xs space-y-2">
              {summary ? (
                Object.entries(summary.collections).map(([k, v]) => (
                  <div
                    key={k}
                    className={`flex items-center justify-between px-2.5 py-1.5 rounded-lg ${
                      isDark ? "bg-black/25" : "bg-slate-50"
                    }`}
                  >
                    <span className="font-medium">{k}</span>
                    <span className={`font-mono truncate max-w-[150px] ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                      {v.last?.identifier ?? "—"}
                    </span>
                  </div>
                ))
              ) : (
                <div className="text-slate-500">Loading telemetry...</div>
              )}
            </div>
          </div>

          <div className="sh-panel rounded-2xl p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-3">
                <h3 className={`text-xs uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                  Collection Inventory
                </h3>
                <span className="font-mono text-xs font-bold text-blue-400">{totalCollected} docs</span>
              </div>
              <div className="text-xs space-y-1.5">
                {summary ? (
                  Object.entries(summary.collections).map(([k, v]) => (
                    <div key={k} className="flex justify-between">
                      <span className={isDark ? "text-slate-300" : "text-slate-700"}>{k}</span>
                      <span className="font-mono text-slate-400">{v.count}</span>
                    </div>
                  ))
                ) : (
                  <div className="text-slate-500">Loading counts...</div>
                )}
              </div>
            </div>
            <div className="mt-4">
              <TrendSmall typeKey="GitHub" />
            </div>
          </div>
        </div>

        {/* Threat Intelligence Summary Strip */}
        <div
          className="sh-panel rounded-2xl p-5 mb-6 cursor-pointer transition hover:border-cyan-500/40"
          onClick={() => navigate("/intelligence")}
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <div className={`p-2.5 rounded-xl border ${isDark ? "bg-blue-500/15 border-blue-500/30" : "bg-blue-50 border-blue-200"}`}>
                <img src={cyberSecurityIcon} alt="Threat Intelligence" className="w-7 h-7 object-contain" />
              </div>
              <div>
                <h3 className="font-display text-base font-bold">Threat Intelligence Workbench</h3>
                <p className={`text-xs ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                  Multi-source IOC enrichment • CISA KEV • FIRST EPSS • InternetDB • STIX 2.1
                </p>
              </div>
            </div>

            <div className="flex items-center gap-5">
              <div className="text-right">
                <p className="font-display text-2xl font-bold">{tiSummary?.total_lookups ?? 0}</p>
                <p className={`text-[11px] ${isDark ? "text-slate-500" : "text-slate-500"}`}>Indexed Lookups</p>
              </div>
              {(tiSummary?.critical_count > 0 || tiSummary?.high_count > 0) && (
                <div className="flex gap-2">
                  {tiSummary.critical_count > 0 && (
                    <span className="px-2.5 py-1 rounded-lg text-xs font-mono font-bold bg-red-500/20 text-red-300 border border-red-500/35">
                      {tiSummary.critical_count} CRIT
                    </span>
                  )}
                  {tiSummary.high_count > 0 && (
                    <span className="px-2.5 py-1 rounded-lg text-xs font-mono font-bold bg-orange-500/20 text-orange-300 border border-orange-500/35">
                      {tiSummary.high_count} HIGH
                    </span>
                  )}
                </div>
              )}
              <span className="text-cyan-400 text-sm font-semibold">Open &rarr;</span>
            </div>
          </div>

          {tiSummary?.recent?.length > 0 && (
            <div className="mt-4 pt-3 border-t border-slate-800/70 flex gap-2 overflow-x-auto">
              {tiSummary.recent.slice(0, 6).map((item, idx) => {
                const sevColors = {
                  critical: "bg-red-500/15 text-red-300 border-red-500/30",
                  high: "bg-orange-500/15 text-orange-300 border-orange-500/30",
                  medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
                  low: "bg-blue-500/15 text-blue-300 border-blue-500/30",
                  clean: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
                };
                const sev = item.threat_score?.severity || "clean";
                return (
                  <span
                    key={idx}
                    className={`px-2.5 py-1 rounded-lg border text-xs font-mono whitespace-nowrap ${sevColors[sev] || "bg-slate-500/15 text-slate-300 border-slate-600/30"}`}
                  >
                    {item.ioc?.length > 28 ? `${item.ioc.substring(0, 28)}...` : item.ioc} ({item.threat_score?.score ?? "?"})
                  </span>
                );
              })}
            </div>
          )}
        </div>

        {/* Collected Profiles */}
        <div className="sh-panel rounded-2xl p-5 w-full mb-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h3 className={`text-xs uppercase tracking-wider font-semibold ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                Collected Profiles
              </h3>
              <p className="font-display text-2xl font-bold mt-1">{profiles?.total ?? "—"}</p>
              <p className={`text-xs mt-0.5 ${isDark ? "text-slate-500" : "text-slate-500"}`}>
                Identifiers persisted in MongoDB across collection runs
              </p>
            </div>
            <div className="flex items-center gap-3">
              {profiles?.profiles?.[0]?.identifier && (
                <div className="text-right hidden sm:block">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">Latest</div>
                  <div className="font-mono text-xs font-semibold">{profiles.profiles[0].identifier}</div>
                </div>
              )}
              <button
                onClick={() => setProfilesOpen(!profilesOpen)}
                className={`px-3.5 py-2 rounded-xl border text-xs font-semibold transition cursor-pointer ${
                  isDark
                    ? "bg-white/5 border-slate-700 hover:border-cyan-500/40 text-slate-200"
                    : "bg-slate-100 border-slate-200 hover:bg-slate-200 text-slate-800"
                }`}
              >
                {profilesOpen ? "Hide Table" : "View All"}
              </button>
            </div>
          </div>

          <div className="mt-4">
            {profiles ? (
              profiles.profiles?.length > 0 ? (
                <div className="flex gap-3 overflow-x-auto py-1">
                  {profiles.profiles.slice(0, 10).map((p) => (
                    <div key={p.identifier} className="sh-subcard min-w-[200px] p-3 rounded-xl">
                      <div className="font-mono text-xs font-semibold truncate">{p.identifier}</div>
                      <div className={`text-[11px] mt-1 truncate ${isDark ? "text-slate-400" : "text-slate-600"}`}>
                        {(p.usernames && p.usernames[0]) || p.platforms.join(", ")}
                      </div>
                      <div className="text-[10px] mt-2 text-cyan-400 font-mono truncate">
                        {p.platforms.join(" • ")}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500">
                  No saved collection profiles yet — run a target in <button onClick={() => navigate("/recon")} className="text-cyan-400 hover:underline cursor-pointer">Recon Suite</button> or <button onClick={() => navigate("/datacollection")} className="text-cyan-400 hover:underline cursor-pointer">Data Collection</button>.
                </p>
              )
            ) : (
              <div className="text-xs text-slate-500">Loading profiles...</div>
            )}
          </div>

          {profilesOpen && profiles?.profiles?.length > 0 && (
            <div className="mt-4 max-h-64 overflow-auto">
              <table className="w-full text-xs table-auto">
                <thead>
                  <tr className={`text-left uppercase tracking-wider text-[10px] border-b ${isDark ? "text-slate-500 border-slate-800" : "text-slate-500 border-slate-200"}`}>
                    <th className="py-2 pr-3">Identifier</th>
                    <th className="py-2 pr-3">Usernames / Handles</th>
                    <th className="py-2 pr-3">Platforms</th>
                    <th className="py-2">Last Collected</th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.profiles.map((p) => (
                    <tr key={p.identifier} className={`border-b ${isDark ? "border-slate-800/60" : "border-slate-100"}`}>
                      <td className="py-2 pr-3 font-mono">{p.identifier}</td>
                      <td className="py-2 pr-3 text-slate-400">{(p.usernames && p.usernames.join(", ")) || "—"}</td>
                      <td className="py-2 pr-3 text-cyan-400 font-mono">{p.platforms.join(", ")}</td>
                      <td className="py-2 text-slate-500">{p.last_collected ? new Date(p.last_collected).toLocaleString() : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

const TrendSmall = ({ typeKey = "Correlation" }) => {
  const [trend, setTrend] = useState(null);

  useEffect(() => {
    authFetch("/api/trends?days=14")
      .then((res) => res.json())
      .then((data) => {
        if (data && data.dates && data.counts) {
          setTrend({ labels: data.dates, values: data.counts[typeKey] || Array(data.dates.length).fill(0) });
        }
      })
      .catch((e) => console.error(e));
  }, [typeKey]);

  if (!trend) return <div className="text-slate-500 text-xs">Loading trend...</div>;

  const chartData = {
    labels: trend.labels,
    datasets: [
      {
        label: typeKey,
        data: trend.values,
        borderColor: "rgba(56, 189, 248, 0.9)",
        backgroundColor: "rgba(56, 189, 248, 0.14)",
        tension: 0.35,
        pointRadius: 0,
        borderWidth: 2,
      },
    ],
  };

  const opts = {
    plugins: { legend: { display: false } },
    scales: { x: { display: false }, y: { display: false } },
    maintainAspectRatio: false,
  };

  return (
    <div style={{ height: 60 }}>
      <Line data={chartData} options={opts} />
    </div>
  );
};

export default Dashboard;
