import React, { useState, useEffect, useRef, useContext } from "react";
import { Link, useNavigate } from "react-router-dom";
import logo from "../assets/logo.png";
import { ThemeContext } from "../contexts/ThemeContext";
import { clearAuth } from "../utils/auth";

function classifyQuickTarget(raw) {
  const cleaned = (raw || "")
    .trim()
    .replace(/^hxxps/i, "https")
    .replace(/^hxxp/i, "http")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\[:\]/g, ":");

  if (!cleaned) return null;

  if (/^CVE-\d{4}-\d{4,}$/i.test(cleaned)) {
    return {
      kind: "CVE",
      badgeClass: "bg-red-500/20 text-red-300 border-red-500/35",
      route: `/intelligence?ioc=${encodeURIComponent(cleaned.toUpperCase())}`,
      hint: "Threat Intel (NVD + KEV + EPSS)",
    };
  }
  if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(cleaned)) {
    return {
      kind: "HASH",
      badgeClass: "bg-orange-500/20 text-orange-300 border-orange-500/35",
      route: `/intelligence?ioc=${encodeURIComponent(cleaned)}`,
      hint: "Threat Intel Lookup",
    };
  }
  if (/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(cleaned)) {
    return {
      kind: "IP",
      badgeClass: "bg-cyan-500/20 text-cyan-300 border-cyan-500/35",
      route: `/intelligence?ioc=${encodeURIComponent(cleaned)}`,
      altRoute: `/recon?tab=domain&q=${encodeURIComponent(cleaned)}`,
      hint: "Threat Intel (InternetDB + Abuse)",
    };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleaned)) {
    return {
      kind: "EMAIL",
      badgeClass: "bg-pink-500/20 text-pink-300 border-pink-500/35",
      route: `/recon?tab=email&q=${encodeURIComponent(cleaned)}`,
      hint: "Email Intel (7 Keyless Probes)",
    };
  }
  if (/^https?:\/\//i.test(cleaned)) {
    return {
      kind: "URL",
      badgeClass: "bg-purple-500/20 text-purple-300 border-purple-500/35",
      route: `/recon?tab=domain&q=${encodeURIComponent(cleaned)}`,
      hint: "Domain & Infra Recon",
    };
  }
  if (/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(cleaned)) {
    return {
      kind: "DOMAIN",
      badgeClass: "bg-purple-500/20 text-purple-300 border-purple-500/35",
      route: `/recon?tab=domain&q=${encodeURIComponent(cleaned)}`,
      hint: "Domain, CT, TLS & Ports",
    };
  }
  const handle = cleaned.replace(/^@/, "");
  return {
    kind: "HANDLE",
    badgeClass: "bg-blue-500/20 text-blue-300 border-blue-500/35",
    route: `/recon?tab=username&q=${encodeURIComponent(handle)}`,
    hint: "Username Hunter (126+ Sites)",
  };
}

const Topbar = () => {
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [focused, setFocused] = useState(false);
  const [engineOnline, setEngineOnline] = useState(null);
  const inputRef = useRef(null);
  const menuRef = useRef(null);
  const { theme, toggleTheme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();

  const detected = classifyQuickTarget(query);

  useEffect(() => {
    let active = true;
    fetch("/api/health")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (active) setEngineOnline(!!(d && d.status === "ok"));
      })
      .catch(() => {
        if (active) setEngineOnline(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      } else if (
        e.key === "/" &&
        document.activeElement?.tagName !== "INPUT" &&
        document.activeElement?.tagName !== "TEXTAREA"
      ) {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    const onDocClick = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const handleQuickLaunch = (e) => {
    e.preventDefault();
    if (!detected) return;
    navigate(detected.route);
    setQuery("");
    setFocused(false);
    inputRef.current?.blur();
  };

  const handleLogout = () => {
    clearAuth();
    setDropdownOpen(false);
    navigate("/login");
    window.location.reload();
  };

  const itemCls = `flex items-center gap-2.5 px-3.5 py-2 rounded-lg text-[13px] cursor-pointer transition ${
    isDark ? "hover:bg-white/[0.06] text-slate-200" : "hover:bg-slate-100 text-slate-700"
  }`;

  return (
    <header className="flex flex-wrap items-center justify-between gap-3 mb-6 relative z-30">
      {/* Universal Command Search Bar */}
      <form
        onSubmit={handleQuickLaunch}
        className={`relative flex-1 min-w-[260px] max-w-xl flex items-center rounded-xl border transition-all duration-150 ${
          focused
            ? isDark
              ? "bg-[#0c1326] border-cyan-400/60 shadow-[0_0_0_3px_rgba(34,211,238,0.12)]"
              : "bg-white border-blue-500 shadow-[0_0_0_3px_rgba(59,130,246,0.12)]"
            : isDark
            ? "bg-[#0c1222]/85 border-slate-800/90 hover:border-slate-700"
            : "bg-white border-slate-200 hover:border-slate-300 shadow-xs"
        }`}
      >
        <svg
          className={`w-4 h-4 ml-3.5 shrink-0 ${focused ? "text-cyan-400" : isDark ? "text-slate-500" : "text-slate-400"}`}
          fill="none"
          viewBox="0 0 24 24"
          stroke="currentColor"
          strokeWidth="2"
        >
          <circle cx="11" cy="11" r="7" />
          <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35" />
        </svg>

        <input
          ref={inputRef}
          type="text"
          value={query}
          onFocus={() => setFocused(true)}
          onBlur={() => setTimeout(() => setFocused(false), 150)}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              setFocused(false);
              inputRef.current?.blur();
            }
          }}
          placeholder="Quick pivot: @username, email, domain, IP, hash, or CVE..."
          className={`w-full bg-transparent px-3 py-2.5 text-[13px] focus:outline-none ${
            isDark ? "text-slate-100 placeholder-slate-500" : "text-slate-900 placeholder-slate-400"
          }`}
        />

        {detected ? (
          <div className="flex items-center gap-1.5 pr-2 shrink-0">
            <span
              className={`px-2 py-0.5 rounded-md text-[10px] font-mono font-bold border ${detected.badgeClass}`}
            >
              {detected.kind}
            </span>
            <button
              type="submit"
              className="px-2.5 py-1 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white text-[11px] font-semibold cursor-pointer transition"
            >
              Run ↵
            </button>
          </div>
        ) : (
          <div className="pr-3 shrink-0 hidden sm:flex items-center gap-1">
            <kbd
              className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${
                isDark
                  ? "bg-slate-900 border-slate-700 text-slate-400"
                  : "bg-slate-100 border-slate-200 text-slate-500"
              }`}
            >
              Ctrl+K
            </kbd>
          </div>
        )}

        {/* Instant routing hint popover */}
        {focused && detected && (
          <div
            className={`absolute left-0 right-0 top-full mt-2 rounded-xl border p-2 shadow-2xl z-50 text-xs ${
              isDark
                ? "bg-[#0b1121] border-slate-700/80 text-slate-200"
                : "bg-white border-slate-200 text-slate-700"
            }`}
          >
            <button
              type="button"
              onMouseDown={() => {
                navigate(detected.route);
                setQuery("");
                setFocused(false);
              }}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg transition cursor-pointer ${
                isDark ? "hover:bg-white/[0.06]" : "hover:bg-slate-100"
              }`}
            >
              <span className="flex items-center gap-2 min-w-0">
                <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold border ${detected.badgeClass}`}>
                  {detected.kind}
                </span>
                <span className="font-mono truncate">{query.trim()}</span>
              </span>
              <span className={`text-[11px] shrink-0 ml-2 ${isDark ? "text-cyan-400" : "text-blue-600"}`}>
                {detected.hint} &rarr;
              </span>
            </button>
            {detected.altRoute && (
              <button
                type="button"
                onMouseDown={() => {
                  navigate(detected.altRoute);
                  setQuery("");
                  setFocused(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-lg transition cursor-pointer mt-1 ${
                  isDark ? "hover:bg-white/[0.06]" : "hover:bg-slate-100"
                }`}
              >
                <span className="font-mono truncate opacity-80">{query.trim()}</span>
                <span className="text-[11px] text-purple-400 shrink-0 ml-2">
                  Infra Recon (Ports / RDAP / TLS) &rarr;
                </span>
              </button>
            )}
          </div>
        )}
      </form>

      {/* Right Status + Controls */}
      <div className="flex items-center gap-2.5">
        {/* Live API Engine Status */}
        <div
          className={`hidden md:flex items-center gap-2 px-3 py-1.5 rounded-xl border text-xs font-medium ${
            engineOnline === false
              ? isDark
                ? "bg-red-500/10 border-red-500/30 text-red-300"
                : "bg-red-50 border-red-200 text-red-700"
              : isDark
              ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
              : "bg-emerald-50 border-emerald-200 text-emerald-700"
          }`}
          title="ShadowHorn Backend & MongoDB Status"
        >
          <span
            className={`w-2 h-2 rounded-full ${
              engineOnline === false ? "bg-red-400" : "bg-emerald-400 sh-pulse-dot"
            }`}
          />
          <span className="font-mono text-[11px]">
            {engineOnline === false ? "Engine Offline" : "Engine Online"}
          </span>
        </div>

        {/* 1-Click Theme Toggle */}
        <button
          onClick={toggleTheme}
          title={isDark ? "Switch to Light Theme" : "Switch to Dark Theme"}
          aria-label="Toggle theme"
          className={`w-10 h-10 rounded-xl border flex items-center justify-center transition cursor-pointer ${
            isDark
              ? "bg-[#0c1222]/85 border-slate-800 text-slate-300 hover:text-cyan-300 hover:border-slate-700"
              : "bg-white border-slate-200 text-slate-600 hover:text-blue-600 hover:border-slate-300"
          }`}
        >
          {isDark ? (
            <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="4" />
              <path strokeLinecap="round" d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
            </svg>
          ) : (
            <svg className="w-[18px] h-[18px]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path strokeLinecap="round" strokeLinejoin="round" d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z" />
            </svg>
          )}
        </button>

        {/* Account Menu */}
        <div className="relative" ref={menuRef}>
          <button
            className={`h-10 pl-1.5 pr-2.5 rounded-xl border cursor-pointer transition flex items-center gap-2 ${
              isDark
                ? "bg-[#0c1222]/85 border-slate-800 hover:border-cyan-500/40"
                : "bg-white border-slate-200 hover:border-blue-400"
            }`}
            onClick={() => setDropdownOpen(!dropdownOpen)}
          >
            <img src={logo} alt="ShadowHorn" className="w-7 h-7 rounded-lg object-cover" />
            <span className={`text-xs font-semibold hidden sm:inline ${isDark ? "text-slate-200" : "text-slate-800"}`}>
              Analyst
            </span>
            <svg
              className={`w-3.5 h-3.5 transition-transform ${dropdownOpen ? "rotate-180" : ""} ${
                isDark ? "text-slate-400" : "text-slate-500"
              }`}
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
            >
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
            </svg>
          </button>

          {dropdownOpen && (
            <div
              className={`absolute right-0 mt-2 w-52 rounded-xl shadow-2xl z-50 border p-1.5 ${
                isDark
                  ? "bg-[#0b1121] text-slate-100 border-slate-700/80"
                  : "bg-white text-slate-900 border-slate-200"
              }`}
            >
              <div className={`px-3 py-1.5 text-[10px] uppercase tracking-wider font-semibold ${isDark ? "text-slate-500" : "text-slate-400"}`}>
                Workspace
              </div>

              <Link to="/settings" className={itemCls} onClick={() => setDropdownOpen(false)}>
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="3" />
                  <path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06A1.65 1.65 0 0015 19.4a1.65 1.65 0 00-1 .6 1.65 1.65 0 00-.33 1.09V21a2 2 0 01-4 0v-.09a1.65 1.65 0 00-.33-1.09 1.65 1.65 0 00-1-.6 1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06A1.65 1.65 0 004.6 15a1.65 1.65 0 00-.6-1 1.65 1.65 0 00-1.09-.33H3a2 2 0 010-4h.09a1.65 1.65 0 001.09-.33 1.65 1.65 0 00.6-1 1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06A1.65 1.65 0 009 4.6a1.65 1.65 0 001-.6 1.65 1.65 0 00.33-1.09V3a2 2 0 014 0v.09a1.65 1.65 0 00.33 1.09 1.65 1.65 0 001 .6 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06A1.65 1.65 0 0019.4 9c.36.27.8.43 1.26.43H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.09.33 1.65 1.65 0 00-.42 1.24z" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span>Settings &amp; API Keys</span>
              </Link>

              <Link to="/data-management" className={itemCls} onClick={() => setDropdownOpen(false)}>
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <ellipse cx="12" cy="5" rx="7" ry="3" />
                  <path d="M5 9c0 1.66 3.13 3 7 3s7-1.34 7-3" />
                  <path d="M5 13c0 1.66 3.13 3 7 3s7-1.34 7-3" />
                  <path d="M5 9v10c0 1.66 3.13 3 7 3s7-1.34 7-3V9" />
                </svg>
                <span>Data Management</span>
              </Link>

              <Link to="/about" className={itemCls} onClick={() => setDropdownOpen(false)}>
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="16" x2="12" y2="12" strokeLinecap="round" />
                  <line x1="12" y1="8" x2="12.01" y2="8" strokeLinecap="round" />
                </svg>
                <span>About ShadowHorn</span>
              </Link>

              <div className={`border-t my-1.5 ${isDark ? "border-slate-800" : "border-slate-200"}`} />

              <button
                onClick={handleLogout}
                className={`w-full text-left flex items-center gap-2.5 px-3.5 py-2 rounded-lg text-[13px] cursor-pointer text-red-400 transition ${
                  isDark ? "hover:bg-red-500/15" : "hover:bg-red-50 text-red-600"
                }`}
              >
                <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4" />
                  <polyline points="16 17 21 12 16 7" strokeLinecap="round" strokeLinejoin="round" />
                  <line x1="21" y1="12" x2="9" y2="12" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span>Sign Out</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};

export default Topbar;
