import React, { useEffect, useState, useContext } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import cyberSecurityIcon from "../assets/icons/cyber-security.png";
import { Line } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Tooltip,
  Legend
} from 'chart.js';
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend);

const StatusPill = ({ ok }) => (
  <span className={`px-2 py-1 rounded-full text-xs font-semibold ${ok ? 'bg-green-600 text-white' : 'bg-red-600 text-white'}`}>
    {ok ? 'OK' : 'DOWN'}
  </span>
);

const Dashboard = () => {
  const navigate = useNavigate();
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const [summary, setSummary] = useState(null);
  const [status, setStatus] = useState(null);
  const [profiles, setProfiles] = useState(null);
  const [profilesOpen, setProfilesOpen] = useState(false);
  const [tiSummary, setTiSummary] = useState(null);

  useEffect(() => {
    const fetchSummary = async () => {
      try {
        const res = await authFetch('/api/dashboard-summary');
        const data = await res.json();
        setSummary(data);
      } catch (e) {
        console.error(e);
      }
    };

    const fetchStatus = async () => {
      try {
        const res = await authFetch('/api/status');
        const data = await res.json();
        setStatus(data);
      } catch (e) {
        console.error(e);
      }
    };

    const fetchTiSummary = async () => {
      try {
        const res = await authFetch('/api/threat-intel/dashboard');
        const data = await res.json();
        setTiSummary(data);
      } catch (e) {
        console.error(e);
      }
    };

    fetchSummary();
    fetchStatus();
    fetchTiSummary();
    const fetchProfiles = async () => {
      try {
        const res = await authFetch('/api/profiles');
        const data = await res.json();
        setProfiles(data);
      } catch (e) {
        console.error(e);
      }
    };
    fetchProfiles();
  }, []);

  return (
    <div
      className={`flex h-screen overflow-hidden ${
        isDark
          ? "bg-gradient-to-b from-gray-900 via-gray-900 to-black"
          : "bg-gray-50"
      }`}
    >
      <Sidebar />
      <div className="flex-1 flex flex-col p-6 overflow-auto relative">
        <Topbar />

        <div className="flex justify-end mb-4">
          <div className="flex items-center gap-3">
            <div
              className={`text-sm ${
                isDark ? "text-gray-300" : "text-gray-700"
              }`}
            >
              APIs
            </div>
            {status ? (
              <div className="flex gap-2">
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>GH</span><StatusPill ok={status.apis.github} /></div>
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>TW</span><StatusPill ok={status.apis.twitter} /></div>
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>BD</span><StatusPill ok={status.apis.breachDirectory} /></div>
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>OR</span><StatusPill ok={status.apis.openRouter} /></div>
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>VT</span><StatusPill ok={status.apis.virusTotal} /></div>
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>SH</span><StatusPill ok={status.apis.shodan} /></div>
                <div className="flex items-center gap-2"><span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-600"}`}>DB</span><StatusPill ok={status.mongodb} /></div>
              </div>
            ) : (
              <div className={isDark ? "text-gray-500" : "text-gray-600"}>Loading...</div>
            )}
          </div>
        </div>

        {/* Quick-Launch Keyless Recon & CTI Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          {[
            {
              title: "Username Hunter",
              subtitle: "126+ platforms • 0 API keys",
              accent: "from-blue-600/20 to-cyan-500/10 border-blue-500/30 hover:border-blue-400",
              badge: "OSINT",
              to: "/recon?tab=username",
            },
            {
              title: "Email Intelligence",
              subtitle: "DNS, Gravatar, PGP, Breaches, Stealers",
              accent: "from-pink-600/20 to-purple-500/10 border-pink-500/30 hover:border-pink-400",
              badge: "7 PROBES",
              to: "/recon?tab=email",
            },
            {
              title: "Domain & Infra Recon",
              subtitle: "crt.sh, RDAP, InternetDB, TLS & Headers",
              accent: "from-purple-600/20 to-indigo-500/10 border-purple-500/30 hover:border-purple-400",
              badge: "KEYLESS",
              to: "/recon?tab=domain",
            },
            {
              title: "Bulk IOC & STIX 2.1",
              subtitle: "Refang logs, CISA KEV, EPSS, Export",
              accent: "from-emerald-600/20 to-teal-500/10 border-emerald-500/30 hover:border-emerald-400",
              badge: "CTI",
              to: "/intelligence",
            },
          ].map((item) => (
            <button
              key={item.title}
              onClick={() => navigate(item.to)}
              className={`text-left p-4 rounded-2xl border bg-gradient-to-br transition transform hover:-translate-y-0.5 ${
                isDark
                  ? item.accent
                  : "bg-white border-gray-200 hover:border-blue-400 shadow-sm"
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className={`font-bold text-sm ${isDark ? "text-white" : "text-gray-900"}`}>{item.title}</span>
                <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${isDark ? "bg-white/10 text-blue-300" : "bg-blue-50 text-blue-700"}`}>
                  {item.badge}
                </span>
              </div>
              <p className={`text-xs ${isDark ? "text-gray-300" : "text-gray-600"}`}>{item.subtitle}</p>
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div
            className={`glass-card shadow-lg backdrop-blur-md rounded-2xl p-6 border ${
              isDark
                ? "bg-white/5 border-white/10"
                : "bg-white border-gray-200"
            }`}
          >
            <h3
              className={`text-sm ${
                isDark ? "text-gray-300" : "text-gray-900"
              }`}
            >
              Total Correlations
            </h3>
            <p
              className={`text-2xl font-bold ${
                isDark ? "text-white" : "text-gray-900"
              }`}
            >
              {summary?.correlation?.count ?? ''}
            </p>
            <p
              className={`text-xs mt-2 ${
                isDark ? "text-gray-400" : "text-gray-600"
              }`}
            >
              Last: {summary?.correlation?.last?.identifier ?? ''}
            </p>
            <div className="mt-4">
              <TrendSmall typeKey="Correlation" />
            </div>
          </div>

          <div
            className={`glass-card shadow-lg backdrop-blur-md rounded-2xl p-6 border ${
              isDark
                ? "bg-white/5 border-white/10"
                : "bg-white border-gray-200"
            }`}
          >
            <h3
              className={`text-sm ${
                isDark ? "text-gray-300" : "text-gray-900"
              }`}
            >
              Latest Collected (by collection)
            </h3>
            <div
              className={`mt-3 text-sm space-y-2 ${
                isDark ? "text-gray-200" : "text-gray-800"
              }`}
            >
              {summary ? Object.entries(summary.collections).map(([k,v]) => (
                <div key={k} className="flex justify-between">
                  <span className={isDark ? "text-gray-300" : "text-gray-800"}>{k}</span>
                  <span className={isDark ? "text-gray-400" : "text-gray-600"}>{v.last?.identifier ?? ''}</span>
                </div>
              )) : <div className={isDark ? "text-gray-400" : "text-gray-600"}>Loading...</div>}
            </div>
          </div>

          <div
            className={`glass-card shadow-lg backdrop-blur-md rounded-2xl p-6 border ${
              isDark
                ? "bg-white/5 border-white/10"
                : "bg-white border-gray-200"
            }`}
          >
            <h3
              className={`text-sm ${
                isDark ? "text-gray-300" : "text-gray-900"
              }`}
            >
              Collection Counts
            </h3>
            <div
              className={`mt-3 text-sm space-y-2 ${
                isDark ? "text-gray-200" : "text-gray-800"
              }`}
            >
              {summary ? Object.entries(summary.collections).map(([k,v]) => (
                <div key={k} className="flex justify-between">
                  <span className={isDark ? "text-gray-300" : "text-gray-800"}>{k}</span>
                  <span className={isDark ? "text-gray-400" : "text-gray-600"}>{v.count}</span>
                </div>
              )) : <div className={isDark ? "text-gray-400" : "text-gray-600"}>Loading...</div>}
            </div>
            <div className="mt-4">
              <TrendSmall typeKey="GitHub" />
            </div>
          </div>
        </div>
        {/* Threat Intelligence Summary Card */}
        <div className={`mt-6 glass-card shadow-lg backdrop-blur-md rounded-2xl p-6 border cursor-pointer transition hover:scale-[1.005] ${isDark ? "bg-white/5 border-white/10" : "bg-white border-gray-200"}`}
          onClick={() => navigate('/intelligence')}
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className={`p-2 rounded-xl ${isDark ? "bg-blue-500/20" : "bg-blue-50"}`}>
                <img src={cyberSecurityIcon} alt="Threat Intelligence" className="w-7 h-7 object-contain" />
              </div>
              <div>
                <h3 className={`text-sm font-semibold ${isDark ? "text-gray-300" : "text-gray-900"}`}>Threat Intelligence</h3>
                <p className={`text-xs ${isDark ? "text-gray-500" : "text-gray-400"}`}>IOC lookups across 6 sources</p>
              </div>
            </div>
            <div className="flex items-center gap-6">
              <div className="text-center">
                <p className={`text-2xl font-bold ${isDark ? "text-white" : "text-gray-900"}`}>{tiSummary?.total_lookups ?? 0}</p>
                <p className={`text-xs ${isDark ? "text-gray-500" : "text-gray-400"}`}>Total Lookups</p>
              </div>
              {(tiSummary?.critical_count > 0 || tiSummary?.high_count > 0) && (
                <div className="flex gap-2">
                  {tiSummary.critical_count > 0 && (
                    <span className="px-2 py-1 rounded-full text-xs font-semibold bg-red-600 text-white">
                      {tiSummary.critical_count} Critical
                    </span>
                  )}
                  {tiSummary.high_count > 0 && (
                    <span className="px-2 py-1 rounded-full text-xs font-semibold bg-orange-500 text-white">
                      {tiSummary.high_count} High
                    </span>
                  )}
                </div>
              )}
              <svg className={`w-5 h-5 ${isDark ? "text-gray-500" : "text-gray-400"}`} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 5l7 7-7 7" />
              </svg>
            </div>
          </div>
          {tiSummary?.recent?.length > 0 && (
            <div className="mt-3 flex gap-2 overflow-x-auto">
              {tiSummary.recent.slice(0, 5).map((item, idx) => {
                const sevColors = { critical: "bg-red-500/20 text-red-400", high: "bg-orange-500/20 text-orange-400", medium: "bg-yellow-500/20 text-yellow-400", low: "bg-blue-500/20 text-blue-400", clean: "bg-green-500/20 text-green-400" };
                const sev = item.threat_score?.severity || "clean";
                return (
                  <span key={idx} className={`px-2 py-1 rounded-md text-xs font-mono whitespace-nowrap ${sevColors[sev] || "bg-gray-500/20 text-gray-400"}`}>
                    {item.ioc?.length > 30 ? item.ioc.substring(0, 30) + '...' : item.ioc} ({item.threat_score?.score ?? '?'})
                  </span>
                );
              })}
            </div>
          )}
        </div>

        {/* Profiles section: full-width preview + expandable list */}
        <div
          className={`mt-6 glass-card shadow-lg backdrop-blur-md rounded-2xl p-6 w-full border ${
            isDark ? "bg-white/5 border-white/10" : "bg-white border-gray-200"
          }`}
        >
          <div className="flex items-start justify-between">
            <div>
              <h3
                className={`text-sm ${
                  isDark ? "text-gray-300" : "text-gray-900"
                }`}
              >
                Collected Profiles
              </h3>
              <p
                className={`text-2xl font-bold ${
                  isDark ? "text-white" : "text-gray-900"
                }`}
              >
                {profiles?.total ?? ''}
              </p>
              <p
                className={`text-xs mt-2 ${
                  isDark ? "text-gray-400" : "text-gray-600"
                }`}
              >
                All identifiers collected across platforms
              </p>
            </div>
            <div className="flex flex-col items-end">
              <div className={`text-sm ${isDark ? "text-gray-300" : "text-gray-700"}`}>Latest</div>
              <div className={isDark ? "text-gray-200 font-semibold" : "text-gray-800 font-semibold"}>{profiles?.profiles?.[0]?.identifier ?? ''}</div>
              <button
                onClick={() => setProfilesOpen(!profilesOpen)}
                className={`mt-3 px-4 py-2 rounded-full text-sm transition ${
                  isDark
                    ? "bg-gray-700 hover:bg-gray-600 text-white"
                    : "bg-gray-100 hover:bg-gray-200 text-gray-800"
                }`}
              >
                {profilesOpen ? 'Hide' : 'View All'}
              </button>
            </div>
          </div>

          <div className="mt-4">
            {profiles ? (
              <div className="flex gap-3 overflow-x-auto py-2">
                {profiles.profiles.slice(0, 10).map((p) => (
                  <div
                    key={p.identifier}
                    className={`min-w-[200px] p-3 rounded-lg ${
                      isDark
                        ? "bg-gray-800/40"
                        : "bg-gray-50 border border-gray-200"
                    }`}
                  >
                    <div className={`text-sm font-semibold truncate ${isDark ? "text-gray-300" : "text-gray-900"}`}>{p.identifier}</div>
                    <div className={`text-xs mt-1 truncate ${isDark ? "text-gray-400" : "text-gray-700"}`}>{(p.usernames && p.usernames[0]) || p.platforms.join(', ')}</div>
                    <div className={`text-xs mt-2 ${isDark ? "text-gray-500" : "text-gray-500"}`}>{p.platforms.join('  ')}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className={isDark ? "text-gray-500" : "text-gray-600"}>Loading profiles...</div>
            )}
          </div>

          {profilesOpen && (
            <div className="mt-4 max-h-64 overflow-auto">
              <table className="w-full text-sm table-auto">
                <thead>
                  <tr
                    className={`text-left text-xs border-b ${
                      isDark
                        ? "text-gray-400 border-white/5"
                        : "text-gray-600 border-gray-200"
                    }`}
                  >
                    <th className="py-2">Identifier</th>
                    <th className="py-2">Usernames / Handles</th>
                    <th className="py-2">Platforms</th>
                    <th className="py-2">Last Collected</th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.profiles.map((p) => (
                    <tr
                      key={p.identifier}
                      className={`border-b ${
                        isDark ? "border-white/3" : "border-gray-100"
                      }`}
                    >
                      <td className={isDark ? "py-2 text-gray-200" : "py-2 text-gray-900"}>{p.identifier}</td>
                      <td className={isDark ? "py-2 text-gray-300" : "py-2 text-gray-800"}>{(p.usernames && p.usernames.join(', ')) || ''}</td>
                      <td className={isDark ? "py-2 text-gray-300" : "py-2 text-gray-800"}>{p.platforms.join(', ')}</td>
                      <td className={isDark ? "py-2 text-gray-400" : "py-2 text-gray-600"}>{p.last_collected ? new Date(p.last_collected).toLocaleString() : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        {/* Footer: sticks to bottom when content is short, flows after content when long */}
        <div
          className={`mt-auto pt-4 flex justify-end border-t ${
            isDark ? "border-white/5" : "border-gray-200"
          }`}
        >
          <button
            onClick={() => navigate('/datacollection')}
            className={`px-5 py-3 rounded-full font-semibold shadow-lg transition ${
              isDark
                ? "bg-gray-700 hover:bg-gray-600 text-white"
                : "bg-blue-600 hover:bg-blue-500 text-white"
            }`}
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
};

const TrendSmall = ({ typeKey = 'Correlation' }) => {
  const [trend, setTrend] = useState(null);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await authFetch('/api/trends?days=14');
        const data = await res.json();
        if (data && data.dates && data.counts) {
          setTrend({ labels: data.dates, values: data.counts[typeKey] || Array(data.dates.length).fill(0) });
        }
      } catch (e) {
        console.error(e);
      }
    };
    load();
  }, [typeKey]);

  if (!trend) return <div className="text-gray-500 text-xs">Loading trend...</div>;

  const chartData = {
    labels: trend.labels,
    datasets: [
      {
        label: typeKey,
        data: trend.values,
        borderColor: 'rgba(99,102,241,0.9)',
        backgroundColor: 'rgba(99,102,241,0.12)',
        tension: 0.3,
        pointRadius: 0,
      }
    ]
  };

  const opts = { plugins: { legend: { display: false } }, scales: { x: { display: false }, y: { display: false } }, maintainAspectRatio: false };

  return (
    <div style={{ height: 64 }}>
      <Line data={chartData} options={opts} />
    </div>
  );
};

export default Dashboard;
