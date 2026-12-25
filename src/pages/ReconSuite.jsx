import React, { useState, useEffect, useContext } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const RISK_STYLES = {
  CRITICAL: "bg-red-500/20 text-red-300 border-red-500/40",
  HIGH: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  MEDIUM: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  LOW: "bg-blue-500/20 text-blue-300 border-blue-500/40",
  CLEAN: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
};

const GRADE_STYLES = {
  A: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
  B: "bg-green-500/20 text-green-300 border-green-500/40",
  C: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  D: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  F: "bg-red-500/20 text-red-300 border-red-500/40",
};

const ReconSuite = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialTab = searchParams.get("tab") || "username";
  const [activeTab, setActiveTab] = useState(
    ["username", "email", "domain"].includes(initialTab) ? initialTab : "username"
  );

  // Username Hunter state
  const [catalog, setCatalog] = useState(null);
  const [usernameInput, setUsernameInput] = useState("");
  const [selectedCategories, setSelectedCategories] = useState([]);
  const [hunterLoading, setHunterLoading] = useState(false);
  const [hunterError, setHunterError] = useState("");
  const [hunterResult, setHunterResult] = useState(null);
  const [resultCategoryFilter, setResultCategoryFilter] = useState("All");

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

  useEffect(() => {
    const t = searchParams.get("tab");
    if (t && ["username", "email", "domain"].includes(t)) {
      setActiveTab(t);
    }
  }, [searchParams]);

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

  const runUsernameHunt = async (overrideUser) => {
    const target = (overrideUser ?? usernameInput).trim();
    if (!target) return;
    setUsernameInput(target);
    setHunterLoading(true);
    setHunterError("");
    setHunterResult(null);
    setResultCategoryFilter("All");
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
      }
    } catch {
      setHunterError("Unable to reach backend API");
    } finally {
      setHunterLoading(false);
    }
  };

  const runEmailIntel = async (overrideEmail) => {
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
      }
    } catch {
      setEmailError("Unable to reach backend API");
    } finally {
      setEmailLoading(false);
    }
  };

  const runDomainRecon = async (overrideTarget) => {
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
      }
    } catch {
      setDomainError("Unable to reach backend API");
    } finally {
      setDomainLoading(false);
    }
  };

  const downloadJSON = (obj, filename) => {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const cardClass = isDark
    ? "bg-white/5 border border-white/10 backdrop-blur-xl rounded-2xl"
    : "bg-white border border-gray-200 shadow-sm rounded-2xl";

  const subCardClass = isDark
    ? "bg-black/30 border border-white/10 rounded-xl"
    : "bg-gray-50 border border-gray-200 rounded-xl";

  const inputClass = isDark
    ? "bg-black/40 border-gray-600 text-white placeholder-gray-500 focus:border-blue-400"
    : "bg-gray-50 border-gray-300 text-gray-900 placeholder-gray-400 focus:border-blue-500";

  return (
    <div
      className={`flex h-screen overflow-hidden ${
        isDark
          ? "bg-gradient-to-b from-gray-900 via-gray-900 to-black text-white"
          : "bg-gray-50 text-gray-900"
      }`}
    >
      <Sidebar />
      <div className="flex-1 flex flex-col p-6 overflow-auto min-h-0">
        <Topbar />

        {/* Header */}
        <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 via-cyan-400 to-purple-400 bg-clip-text text-transparent">
              Recon Suite
            </h1>
            <p className={`text-sm mt-1 ${isDark ? "text-gray-400" : "text-gray-600"}`}>
              Instant, zero-API-key reconnaissance across usernames, emails, domains, and infrastructure.
            </p>
          </div>
          {catalog && (
            <div className={`px-3 py-1.5 rounded-full text-xs font-mono border ${isDark ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300" : "bg-emerald-50 border-emerald-200 text-emerald-700"}`}>
              {catalog.total_sites} Platforms &bull; {catalog.api_backed_sites} API-Verified &bull; Keyless Ready
            </div>
          )}
        </div>

        {/* Mode Tabs */}
        <div className="flex flex-wrap gap-2 mb-6">
          {[
            { id: "username", label: `Username Hunter (${catalog?.total_sites || "126+"})` },
            { id: "email", label: "Email Intelligence (7 Probes)" },
            { id: "domain", label: "Domain & Infra Recon" },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => switchTab(tab.id)}
              className={`px-4 py-2.5 rounded-xl text-sm font-semibold transition ${
                activeTab === tab.id
                  ? "bg-blue-600 text-white shadow-lg shadow-blue-600/25"
                  : isDark
                  ? "bg-white/5 text-gray-300 hover:bg-white/10 border border-white/10"
                  : "bg-white text-gray-700 hover:bg-gray-100 border border-gray-200"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* ===================== TAB 1: USERNAME HUNTER ===================== */}
        {activeTab === "username" && (
          <div className="space-y-6 max-w-6xl">
            <div className={`${cardClass} p-5`}>
              <div className="flex flex-wrap gap-3 items-center">
                <input
                  type="text"
                  value={usernameInput}
                  onChange={(e) => setUsernameInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runUsernameHunt()}
                  placeholder="Enter target handle (e.g. torvalds, furious-05)..."
                  className={`flex-1 min-w-[240px] px-4 py-3 rounded-xl border text-sm focus:outline-none ${inputClass}`}
                />
                <button
                  onClick={() => runUsernameHunt()}
                  disabled={hunterLoading || !usernameInput.trim()}
                  className="px-6 py-3 bg-blue-600 hover:bg-blue-500 text-white rounded-xl font-semibold text-sm disabled:opacity-50 transition shadow-lg"
                >
                  {hunterLoading ? "Hunting 126+ Sites..." : "Hunt Username"}
                </button>
              </div>

              {catalog?.categories && (
                <div className="mt-4 flex flex-wrap items-center gap-2">
                  <span className={`text-xs ${isDark ? "text-gray-400" : "text-gray-500"}`}>Filter categories:</span>
                  <button
                    onClick={() => setSelectedCategories([])}
                    className={`px-2.5 py-1 rounded-full text-xs font-medium transition ${
                      selectedCategories.length === 0
                        ? "bg-blue-600 text-white"
                        : isDark ? "bg-white/5 text-gray-400 hover:bg-white/10" : "bg-gray-100 text-gray-600"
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
                        className={`px-2.5 py-1 rounded-full text-xs font-medium transition ${
                          active
                            ? "bg-cyan-600 text-white"
                            : isDark ? "bg-white/5 text-gray-300 hover:bg-white/10" : "bg-gray-100 text-gray-700 hover:bg-gray-200"
                        }`}
                      >
                        {cat} ({count})
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {hunterError && (
              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-sm">{hunterError}</div>
            )}

            {hunterResult && (
              <div className="space-y-5">
                {/* KPI Tiles */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className={`${cardClass} p-4`}>
                    <p className="text-xs text-gray-400">Profiles Found</p>
                    <p className="text-2xl font-bold text-blue-400 mt-1">
                      {hunterResult.total_found} <span className="text-sm font-normal text-gray-400">/ {hunterResult.total_checked}</span>
                    </p>
                  </div>
                  <div className={`${cardClass} p-4`}>
                    <p className="text-xs text-gray-400">High Confidence</p>
                    <p className="text-2xl font-bold text-emerald-400 mt-1">{hunterResult.high_confidence_found}</p>
                  </div>
                  <div className={`${cardClass} p-4`}>
                    <p className="text-xs text-gray-400">Scan Time</p>
                    <p className="text-2xl font-bold text-cyan-400 mt-1">{hunterResult.elapsed_seconds}s</p>
                  </div>
                  <div className={`${cardClass} p-4 flex items-center justify-between`}>
                    <div>
                      <p className="text-xs text-gray-400">Pivots Mined</p>
                      <p className="text-2xl font-bold text-purple-400 mt-1">
                        {(hunterResult.pivots?.emails?.length || 0) + (hunterResult.pivots?.websites?.length || 0) + (hunterResult.pivots?.locations?.length || 0)}
                      </p>
                    </div>
                    <button
                      onClick={() => downloadJSON(hunterResult, `shadowhorn_username_${hunterResult.username}.json`)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${isDark ? "bg-white/5 border-white/15 hover:bg-white/10" : "bg-gray-100 border-gray-300 hover:bg-gray-200"}`}
                    >
                      JSON
                    </button>
                  </div>
                </div>

                {/* Clickable Pivot Strip */}
                {((hunterResult.pivots?.emails?.length || 0) > 0 || (hunterResult.pivots?.websites?.length || 0) > 0 || (hunterResult.pivots?.locations?.length || 0) > 0) && (
                  <div className={`${cardClass} p-4 space-y-2 text-xs`}>
                    <p className="font-semibold uppercase tracking-wider text-blue-400">Discovered Pivots (Click to Investigate)</p>
                    <div className="flex flex-wrap gap-2">
                      {(hunterResult.pivots?.emails || []).map((em) => (
                        <button
                          key={em}
                          onClick={() => { switchTab("email"); runEmailIntel(em); }}
                          className="px-2.5 py-1 rounded-full bg-pink-500/20 text-pink-300 border border-pink-500/30 hover:bg-pink-500/30 transition"
                        >
                          Email: {em} &rarr;
                        </button>
                      ))}
                      {(hunterResult.pivots?.websites || []).map((ws) => (
                        <button
                          key={ws}
                          onClick={() => { switchTab("domain"); runDomainRecon(ws); }}
                          className="px-2.5 py-1 rounded-full bg-purple-500/20 text-purple-300 border border-purple-500/30 hover:bg-purple-500/30 transition"
                        >
                          Web: {ws.replace(/^https?:\/\//, "").slice(0, 35)} &rarr;
                        </button>
                      ))}
                      {(hunterResult.pivots?.locations || []).map((loc) => (
                        <span key={loc} className="px-2.5 py-1 rounded-full bg-teal-500/20 text-teal-300 border border-teal-500/30">
                          Location: {loc}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Result Category Filter + Grid */}
                <div className={`${cardClass} p-5`}>
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                    <h3 className="font-bold text-base">Discovered Accounts</h3>
                    <div className="flex flex-wrap gap-1.5">
                      {["All", ...Object.keys(hunterResult.categories_breakdown || {})].map((cat) => (
                        <button
                          key={cat}
                          onClick={() => setResultCategoryFilter(cat)}
                          className={`px-2.5 py-1 rounded-full text-xs font-medium transition ${
                            resultCategoryFilter === cat
                              ? "bg-blue-600 text-white"
                              : isDark ? "bg-white/5 text-gray-300 hover:bg-white/10" : "bg-gray-100 text-gray-700"
                          }`}
                        >
                          {cat}{cat !== "All" ? ` (${hunterResult.categories_breakdown[cat]})` : ""}
                        </button>
                      ))}
                    </div>
                  </div>

                  {hunterResult.found_profiles?.length === 0 ? (
                    <p className="text-sm text-gray-400">No public accounts matched this username.</p>
                  ) : (
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                      {(hunterResult.found_profiles || [])
                        .filter((p) => resultCategoryFilter === "All" || p.category === resultCategoryFilter)
                        .map((p) => (
                          <a
                            key={`${p.site}-${p.url}`}
                            href={p.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={`${subCardClass} p-3.5 block hover:border-blue-400 transition`}
                          >
                            <div className="flex items-start justify-between gap-2 mb-1.5">
                              <div className="flex items-center gap-2 min-w-0">
                                {p.metadata?.avatar_url && (
                                  <img src={p.metadata.avatar_url} alt="" className="w-7 h-7 rounded-full object-cover shrink-0 bg-gray-800" onError={(e) => { e.currentTarget.style.display = "none"; }} />
                                )}
                                <span className="font-semibold text-sm truncate">{p.site}</span>
                              </div>
                              <div className="flex items-center gap-1 shrink-0">
                                <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${p.verification === "json_api" ? "bg-emerald-500/20 text-emerald-300" : "bg-blue-500/20 text-blue-300"}`}>
                                  {p.verification === "json_api" ? "API" : "META"}
                                </span>
                                <span className={`px-1.5 py-0.5 rounded text-[10px] ${isDark ? "bg-white/10 text-gray-300" : "bg-gray-200 text-gray-700"}`}>
                                  {p.category}
                                </span>
                              </div>
                            </div>
                            {p.metadata?.display_name && (
                              <p className="text-xs font-medium truncate">{p.metadata.display_name}</p>
                            )}
                            {p.metadata?.bio && (
                              <p className={`text-xs line-clamp-2 mt-0.5 ${isDark ? "text-gray-400" : "text-gray-600"}`}>{p.metadata.bio}</p>
                            )}
                            <div className="flex items-center justify-between gap-2 mt-2 text-[11px]">
                              <span className="text-blue-400 truncate">{p.url}</span>
                              <span className="text-gray-500 shrink-0">{p.latency_ms}ms</span>
                            </div>
                          </a>
                        ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ===================== TAB 2: EMAIL INTELLIGENCE ===================== */}
        {activeTab === "email" && (
          <div className="space-y-6 max-w-6xl">
            <div className={`${cardClass} p-5`}>
              <div className="flex flex-wrap gap-3 items-center">
                <input
                  type="email"
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runEmailIntel()}
                  placeholder="Enter target email (e.g. torvalds@linux-foundation.org)..."
                  className={`flex-1 min-w-[240px] px-4 py-3 rounded-xl border text-sm focus:outline-none ${inputClass}`}
                />
                <button
                  onClick={() => runEmailIntel()}
                  disabled={emailLoading || !emailInput.trim()}
                  className="px-6 py-3 bg-blue-600 hover:bg-blue-500 text-white rounded-xl font-semibold text-sm disabled:opacity-50 transition shadow-lg"
                >
                  {emailLoading ? "Analyzing (7 Probes)..." : "Analyze Email"}
                </button>
              </div>
              <p className={`text-xs mt-2 ${isDark ? "text-gray-400" : "text-gray-500"}`}>
                Runs DNS MX/SPF/DMARC, Gravatar, OpenPGP Keyservers, XposedOrNot Breaches, GitHub Pivot, and HudsonRock Info-Stealer checks with zero API keys.
              </p>
            </div>

            {emailError && (
              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-sm">{emailError}</div>
            )}

            {emailResult && (
              <div className="space-y-5">
                <div className={`${cardClass} p-5 flex flex-wrap items-center justify-between gap-4`}>
                  <div>
                    <h3 className="text-xl font-bold font-mono">{emailResult.email}</h3>
                    <p className={`text-xs mt-1 ${isDark ? "text-gray-400" : "text-gray-600"}`}>
                      Type: <strong>{emailResult.domain_info?.domain_type}</strong> &bull; Mail Host: <strong>{emailResult.dns_security?.mail_provider}</strong> &bull; Completed in {emailResult.elapsed_seconds}s
                    </p>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className={`px-4 py-1.5 rounded-full text-xs font-bold border ${RISK_STYLES[emailResult.risk_level] || RISK_STYLES.LOW}`}>
                      RISK: {emailResult.risk_level} ({emailResult.risk_score}/100)
                    </span>
                    <button
                      onClick={() => downloadJSON(emailResult, `shadowhorn_email_${emailResult.email}.json`)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${isDark ? "bg-white/5 border-white/15 hover:bg-white/10" : "bg-gray-100 border-gray-300"}`}
                    >
                      JSON
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-sm">
                  {/* DNS Security */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <div className="flex items-center justify-between">
                      <h4 className="font-bold">DNS &amp; Mail Security</h4>
                      <button
                        onClick={() => { switchTab("domain"); runDomainRecon(emailResult.domain_info?.domain); }}
                        className="text-xs text-blue-400 hover:underline"
                      >
                        Recon Domain &rarr;
                      </button>
                    </div>
                    <p className="text-xs">Provider: <strong>{emailResult.dns_security?.mail_provider}</strong></p>
                    <div className="flex flex-wrap gap-1.5 text-xs">
                      <span className={`px-2 py-0.5 rounded ${emailResult.dns_security?.has_mx ? "bg-emerald-500/20 text-emerald-300" : "bg-red-500/20 text-red-300"}`}>
                        MX: {emailResult.dns_security?.has_mx ? "OK" : "Missing"}
                      </span>
                      <span className={`px-2 py-0.5 rounded ${emailResult.dns_security?.has_spf ? "bg-emerald-500/20 text-emerald-300" : "bg-amber-500/20 text-amber-300"}`}>
                        SPF: {emailResult.dns_security?.has_spf ? "Present" : "Missing"}
                      </span>
                      <span className={`px-2 py-0.5 rounded ${emailResult.dns_security?.dmarc_policy === "reject" || emailResult.dns_security?.dmarc_policy === "quarantine" ? "bg-emerald-500/20 text-emerald-300" : "bg-amber-500/20 text-amber-300"}`}>
                        DMARC: {emailResult.dns_security?.dmarc_policy || "None"}
                      </span>
                    </div>
                  </div>

                  {/* Gravatar */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <h4 className="font-bold">Gravatar Profile</h4>
                    {emailResult.gravatar?.found ? (
                      <div className="flex items-start gap-3">
                        {emailResult.gravatar.avatar_url && (
                          <img src={emailResult.gravatar.avatar_url} alt="" className="w-12 h-12 rounded-full object-cover" />
                        )}
                        <div className="text-xs space-y-1 min-w-0">
                          <p className="font-semibold">{emailResult.gravatar.display_name || "Profile Found"}</p>
                          {emailResult.gravatar.location && <p className="text-gray-400">{emailResult.gravatar.location}</p>}
                          {emailResult.gravatar.profile_url && (
                            <a href={emailResult.gravatar.profile_url} target="_blank" rel="noreferrer" className="text-blue-400 hover:underline block truncate">
                              Open Gravatar &rarr;
                            </a>
                          )}
                        </div>
                      </div>
                    ) : (
                      <p className="text-xs text-gray-400">No Gravatar profile found.</p>
                    )}
                  </div>

                  {/* OpenPGP */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <h4 className="font-bold">OpenPGP Keyservers</h4>
                    {emailResult.pgp?.found ? (
                      <div className="text-xs space-y-1.5">
                        <p className="text-emerald-400 font-semibold">{emailResult.pgp.keys?.length || 1} public key(s) discovered</p>
                        {(emailResult.pgp.uids || []).slice(0, 4).map((uid) => (
                          <p key={uid} className="font-mono text-[11px] truncate text-gray-300">{uid}</p>
                        ))}
                        {emailResult.pgp.alternate_emails?.length > 0 && (
                          <div className="flex flex-wrap gap-1 pt-1">
                            {emailResult.pgp.alternate_emails.map((alt) => (
                              <button
                                key={alt}
                                onClick={() => runEmailIntel(alt)}
                                className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 hover:bg-amber-500/30"
                              >
                                Alt: {alt} &rarr;
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-xs text-gray-400">No public PGP keys indexed.</p>
                    )}
                  </div>

                  {/* Breaches (XposedOrNot) */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <h4 className="font-bold">Breaches (XposedOrNot)</h4>
                    <p className={`text-xs font-semibold ${(emailResult.breaches?.breach_count || 0) > 0 ? "text-red-400" : "text-emerald-400"}`}>
                      {emailResult.breaches?.breach_count || 0} known breach(es)
                    </p>
                    {emailResult.breaches?.breaches?.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 text-xs">
                        {emailResult.breaches.breaches.slice(0, 10).map((b, idx) => (
                          <span key={idx} className="px-2 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/30">
                            {b.name || b}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* HudsonRock Info-Stealer */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <h4 className="font-bold">Info-Stealer Exposure (HudsonRock)</h4>
                    {emailResult.hudsonrock?.compromised ? (
                      <div className="text-xs text-red-300 space-y-1">
                        <p className="font-bold text-red-400">COMPROMISED ({emailResult.hudsonrock.stealers_count} stealer log(s))</p>
                        <p>User services: {emailResult.hudsonrock.total_user_services || 0} &bull; Corporate: {emailResult.hudsonrock.total_corporate_services || 0}</p>
                      </div>
                    ) : (
                      <p className="text-xs text-emerald-400">No info-stealer infections reported.</p>
                    )}
                  </div>

                  {/* GitHub Pivot */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <h4 className="font-bold">GitHub Account Pivot</h4>
                    {emailResult.github?.found ? (
                      <div className="space-y-2">
                        {emailResult.github.accounts.map((acc) => (
                          <div key={acc.username} className="flex items-center justify-between text-xs">
                            <a href={acc.url} target="_blank" rel="noreferrer" className="text-blue-400 font-mono hover:underline">
                              @{acc.username}
                            </a>
                            <button
                              onClick={() => { switchTab("username"); runUsernameHunt(acc.username); }}
                              className="px-2 py-0.5 rounded bg-blue-600/30 text-blue-300 hover:bg-blue-600/50"
                            >
                              Hunt Handle &rarr;
                            </button>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-gray-400">No matching public GitHub account found.</p>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ===================== TAB 3: DOMAIN & INFRA RECON ===================== */}
        {activeTab === "domain" && (
          <div className="space-y-6 max-w-6xl">
            <div className={`${cardClass} p-5`}>
              <div className="flex flex-wrap gap-3 items-center">
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runDomainRecon()}
                  placeholder="Enter domain, URL, or public IP (e.g. scanme.nmap.org, github.com)..."
                  className={`flex-1 min-w-[240px] px-4 py-3 rounded-xl border text-sm focus:outline-none ${inputClass}`}
                />
                <button
                  onClick={() => runDomainRecon()}
                  disabled={domainLoading || !domainInput.trim()}
                  className="px-6 py-3 bg-blue-600 hover:bg-blue-500 text-white rounded-xl font-semibold text-sm disabled:opacity-50 transition shadow-lg"
                >
                  {domainLoading ? "Scanning Target..." : "Scan Infrastructure"}
                </button>
              </div>
              <p className={`text-xs mt-2 ${isDark ? "text-gray-400" : "text-gray-500"}`}>
                Enumerates DNS (DoH), Certificate Transparency subdomains (crt.sh), RDAP registration, Shodan InternetDB ports/CPEs/CVEs, live TLS certificate, and HTTP security headers — zero API keys.
              </p>
            </div>

            {domainError && (
              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400 text-sm">{domainError}</div>
            )}

            {domainResult && (
              <div className="space-y-5">
                {/* Summary Banner */}
                <div className={`${cardClass} p-5 flex flex-wrap items-center justify-between gap-4`}>
                  <div>
                    <h3 className="text-xl font-bold font-mono">{domainResult.target}</h3>
                    <p className={`text-xs mt-1 ${isDark ? "text-gray-400" : "text-gray-600"}`}>
                      IPs: <strong>{(domainResult.summary?.resolved_ips || []).slice(0, 4).join(", ") || "None"}</strong> &bull;
                      Subdomains: <strong>{domainResult.summary?.subdomains_count || 0}</strong> &bull;
                      Finished in {domainResult.elapsed_seconds}s
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-3 py-1 rounded-full text-xs font-bold border ${GRADE_STYLES[domainResult.summary?.http_security_grade] || "bg-gray-500/20 text-gray-300 border-gray-500/40"}`}>
                      HTTP Headers: {domainResult.summary?.http_security_grade || "N/A"}
                    </span>
                    <span className={`px-3 py-1 rounded-full text-xs font-bold border ${domainResult.summary?.dnssec ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40" : "bg-gray-500/20 text-gray-300 border-gray-500/40"}`}>
                      DNSSEC: {domainResult.summary?.dnssec ? "Yes" : "No"}
                    </span>
                    {(domainResult.summary?.cves?.length || 0) > 0 && (
                      <span className="px-3 py-1 rounded-full text-xs font-bold bg-red-500/20 text-red-300 border border-red-500/40">
                        {domainResult.summary.cves.length} CVE(s)
                      </span>
                    )}
                    <button
                      onClick={() => downloadJSON(domainResult, `shadowhorn_recon_${domainResult.target}.json`)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${isDark ? "bg-white/5 border-white/15 hover:bg-white/10" : "bg-gray-100 border-gray-300"}`}
                    >
                      JSON
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
                  {/* Shodan InternetDB */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <h4 className="font-bold text-sm">Open Ports &amp; CVEs (InternetDB)</h4>
                    <div className="flex flex-wrap gap-1.5">
                      {(domainResult.summary?.open_ports || []).length > 0 ? (
                        domainResult.summary.open_ports.map((p) => (
                          <span key={p} className="px-2 py-0.5 rounded font-mono bg-blue-500/20 text-blue-300 border border-blue-500/30">
                            TCP/{p}
                          </span>
                        ))
                      ) : (
                        <span className="text-gray-400">No open ports indexed</span>
                      )}
                    </div>
                    {(domainResult.summary?.cpes || []).length > 0 && (
                      <div className="pt-1 space-y-0.5 text-[11px] font-mono text-gray-400">
                        {domainResult.summary.cpes.slice(0, 5).map((cpe) => (
                          <p key={cpe} className="truncate">{cpe}</p>
                        ))}
                      </div>
                    )}
                    {(domainResult.summary?.cves || []).length > 0 && (
                      <div className="pt-1 flex flex-wrap gap-1">
                        {domainResult.summary.cves.slice(0, 12).map((cve) => (
                          <button
                            key={cve}
                            onClick={() => navigate("/intelligence")}
                            className="px-1.5 py-0.5 rounded font-mono text-[10px] bg-red-500/20 text-red-300 hover:bg-red-500/30"
                            title="Inspect in Threat Intelligence"
                          >
                            {cve}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* TLS Certificate */}
                  <div className={`${cardClass} p-4 space-y-1.5`}>
                    <h4 className="font-bold text-sm">TLS Certificate</h4>
                    {domainResult.tls?.available ? (
                      <>
                        <p>Issuer: <strong>{domainResult.tls.issuer_org || "Unknown"}</strong></p>
                        <p>Protocol: <span className="font-mono">{domainResult.tls.protocol}</span></p>
                        <p>Expires: <strong>{domainResult.tls.days_remaining != null ? `${domainResult.tls.days_remaining} days` : domainResult.tls.not_after}</strong></p>
                        {(domainResult.tls.sans || []).length > 0 && (
                          <p className="text-gray-400 break-all pt-1">
                            SANs: {domainResult.tls.sans.slice(0, 8).join(", ")}
                          </p>
                        )}
                      </>
                    ) : (
                      <p className="text-gray-400">Port 443 TLS not reachable.</p>
                    )}
                  </div>

                  {/* HTTP Security Headers */}
                  <div className={`${cardClass} p-4 space-y-1.5`}>
                    <h4 className="font-bold text-sm">HTTP Security Headers</h4>
                    {domainResult.http_headers?.available ? (
                      <>
                        <p>Server: <span className="font-mono">{domainResult.http_headers.server || "Hidden"}</span></p>
                        <div className="flex flex-wrap gap-1 pt-1">
                          {Object.keys(domainResult.http_headers.present || {}).map((h) => (
                            <span key={h} className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">{h}</span>
                          ))}
                          {(domainResult.http_headers.missing || []).map((h) => (
                            <span key={h} className="px-2 py-0.5 rounded bg-red-500/15 text-red-300">Missing: {h}</span>
                          ))}
                        </div>
                      </>
                    ) : (
                      <p className="text-gray-400">HTTP endpoint not reachable.</p>
                    )}
                  </div>

                  {/* RDAP */}
                  <div className={`${cardClass} p-4 space-y-1.5`}>
                    <h4 className="font-bold text-sm">RDAP Registration</h4>
                    {domainResult.rdap?.found ? (
                      <>
                        <p>Registrar / Org: <strong>{domainResult.rdap.registrar || domainResult.rdap.name || "N/A"}</strong></p>
                        {domainResult.rdap.created && <p>Created: {domainResult.rdap.created.split("T")[0]}</p>}
                        {domainResult.rdap.expires && <p>Expires: {domainResult.rdap.expires.split("T")[0]}</p>}
                        {(domainResult.rdap.nameservers || []).length > 0 && (
                          <p className="text-gray-400 break-all">NS: {domainResult.rdap.nameservers.slice(0, 4).join(", ")}</p>
                        )}
                      </>
                    ) : (
                      <p className="text-gray-400">No RDAP record returned.</p>
                    )}
                  </div>

                  {/* DNS Records */}
                  <div className={`${cardClass} p-4 space-y-1.5`}>
                    <h4 className="font-bold text-sm">DNS Records (DoH)</h4>
                    {["A", "AAAA", "MX", "NS", "CAA"].map((rt) => {
                      const vals = domainResult.dns?.records?.[rt] || [];
                      if (!vals.length) return null;
                      return (
                        <p key={rt} className="truncate">
                          <span className="font-mono font-bold text-blue-400 mr-1.5">{rt}</span>
                          <span className="text-gray-300">{vals.slice(0, 3).join(", ")}</span>
                        </p>
                      );
                    })}
                  </div>

                  {/* CT Subdomains */}
                  <div className={`${cardClass} p-4 space-y-2`}>
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="font-bold text-sm">CT Subdomains ({domainResult.subdomains?.count || 0})</h4>
                      {(domainResult.subdomains?.subdomains?.length || 0) > 0 && (
                        <input
                          type="text"
                          value={subFilter}
                          onChange={(e) => setSubFilter(e.target.value)}
                          placeholder="Filter..."
                          className={`px-2 py-0.5 rounded border text-[11px] w-28 ${inputClass}`}
                        />
                      )}
                    </div>
                    <div className="max-h-36 overflow-auto space-y-1 font-mono text-[11px]">
                      {(domainResult.subdomains?.subdomains || [])
                        .filter((s) => !subFilter || s.includes(subFilter.toLowerCase()))
                        .slice(0, 50)
                        .map((s) => (
                          <button
                            key={s}
                            onClick={() => runDomainRecon(s)}
                            className="block text-left text-blue-400 hover:underline truncate w-full"
                          >
                            {s}
                          </button>
                        ))}
                      {(domainResult.subdomains?.subdomains?.length || 0) === 0 && (
                        <span className="text-gray-400 font-sans">No subdomains found in crt.sh</span>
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
  );
};

export default ReconSuite;
