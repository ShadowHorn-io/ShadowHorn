import React, { useState, useEffect, useRef, useContext } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import logo from "../assets/logo.png";
import { ThemeContext } from "../contexts/ThemeContext";
import { clearAuth } from "../utils/auth";

const ROUTE_TITLES = {
  "/dashboard": "Overview",
  "/profiler": "Target Profiler",
  "/recon": "Recon",
  "/intelligence": "Threat Intel",
  "/node-visualization": "Entity Graph",
  "/datacollection": "Collection",
  "/datacorrelation": "Correlation",
  "/data-preview": "Data Explorer",
  "/reports": "Reports",
  "/data-management": "Storage",
  "/settings": "Settings",
  "/about": "About",
};

const QUICK_PAGES = [
  { label: "Overview", path: "/dashboard", hint: "Workspace metrics & activity" },
  { label: "Unified Target Profiler", path: "/profiler", hint: "Single-target profile, correlation & dossier" },
  { label: "Recon — Username Search", path: "/recon?tab=username", hint: "126+ platforms" },
  { label: "Recon — Email Investigation", path: "/recon?tab=email", hint: "DNS, PGP, breaches, stealers" },
  { label: "Recon — Domain & Infrastructure", path: "/recon?tab=domain", hint: "DNS, crt.sh, RDAP, TLS, ports" },
  { label: "Threat Intel — IOC Lookup", path: "/intelligence", hint: "IP, domain, hash, CVE enrichment" },
  { label: "Threat Intel — Bulk Log Extractor", path: "/intelligence?tab=bulk", hint: "Defanged log parsing & STIX export" },
  { label: "Entity Graph", path: "/node-visualization", hint: "Interactive relationship pivot graph" },
  { label: "Settings", path: "/settings", hint: "API keys & account security" },
];

function classifyTarget(raw) {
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
      route: `/intelligence?ioc=${encodeURIComponent(cleaned.toUpperCase())}`,
      description: "Inspect in Threat Intel (NVD, CISA KEV, EPSS)",
    };
  }
  if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(cleaned)) {
    return {
      kind: "Hash",
      route: `/intelligence?ioc=${encodeURIComponent(cleaned)}`,
      description: "Lookup file hash in Threat Intel",
    };
  }
  if (/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(cleaned)) {
    return {
      kind: "IP",
      route: `/intelligence?ioc=${encodeURIComponent(cleaned)}`,
      altRoute: `/recon?tab=domain&q=${encodeURIComponent(cleaned)}`,
      description: "Lookup IP reputation & ports",
    };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleaned)) {
    return {
      kind: "Email",
      route: `/recon?tab=email&q=${encodeURIComponent(cleaned)}`,
      description: "Run email intelligence checks",
    };
  }
  if (
    /^https?:\/\//i.test(cleaned) ||
    /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(cleaned)
  ) {
    return {
      kind: "Domain",
      route: `/recon?tab=domain&q=${encodeURIComponent(cleaned)}`,
      description: "Enumerate DNS, subdomains, TLS & ports",
    };
  }
  const handle = cleaned.replace(/^@/, "");
  return {
    kind: "Username",
    route: `/recon?tab=username&q=${encodeURIComponent(handle)}`,
    description: `Search @${handle} across 126+ platforms`,
  };
}

const Topbar = () => {
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const paletteInputRef = useRef(null);
  const menuRef = useRef(null);
  const { theme, toggleTheme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const location = useLocation();

  const pageTitle = ROUTE_TITLES[location.pathname] || "Workspace";
  const detected = classifyTarget(query);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === "Escape") {
        setPaletteOpen(false);
        setDropdownOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (paletteOpen) {
      setTimeout(() => paletteInputRef.current?.focus(), 20);
    } else {
      setQuery("");
    }
  }, [paletteOpen]);

  useEffect(() => {
    const onDocClick = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const go = (dest) => {
    setPaletteOpen(false);
    setQuery("");
    navigate(dest);
  };

  const handlePaletteSubmit = (e) => {
    e.preventDefault();
    if (detected) {
      go(detected.route);
    }
  };

  const handleLogout = () => {
    clearAuth();
    setDropdownOpen(false);
    navigate("/login");
    window.location.reload();
  };

  const matchingPages = query.trim()
    ? QUICK_PAGES.filter(
        (p) =>
          p.label.toLowerCase().includes(query.trim().toLowerCase()) ||
          p.hint.toLowerCase().includes(query.trim().toLowerCase())
      )
    : QUICK_PAGES;

  const menuItemCls = `flex items-center gap-2.5 px-3 py-1.5 rounded-md text-[13px] cursor-pointer transition ${
    isDark ? "text-zinc-300 hover:bg-white/[0.06] hover:text-white" : "text-zinc-700 hover:bg-zinc-100"
  }`;

  return (
    <>
      <header
        className={`flex items-center justify-between gap-4 pb-4 mb-6 border-b ${
          isDark ? "border-[#20222b]" : "border-zinc-200"
        }`}
      >
        {/* Breadcrumb */}
        <div className="flex items-center gap-2 text-[13px] min-w-0">
          <span className={isDark ? "text-zinc-500" : "text-zinc-400"}>ShadowHorn</span>
          <span className={isDark ? "text-zinc-700" : "text-zinc-300"}>/</span>
          <span className={`font-medium truncate ${isDark ? "text-zinc-100" : "text-zinc-900"}`}>
            {pageTitle}
          </span>
        </div>

        {/* Right Controls */}
        <div className="flex items-center gap-2">
          {/* Quiet Command Palette Trigger */}
          <button
            onClick={() => setPaletteOpen(true)}
            className={`flex items-center justify-between gap-6 px-3 h-8 rounded-md border text-[12px] transition cursor-pointer ${
              isDark
                ? "bg-[#111217] border-[#20222b] text-zinc-400 hover:border-[#2e313d] hover:text-zinc-200"
                : "bg-white border-zinc-200 text-zinc-500 hover:border-zinc-300 hover:text-zinc-800"
            }`}
          >
            <span className="flex items-center gap-2">
              <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="7" />
                <path strokeLinecap="round" d="M21 21l-4.35-4.35" />
              </svg>
              <span className="hidden sm:inline">Search target or jump...</span>
              <span className="sm:hidden">Search...</span>
            </span>
            <kbd
              className={`hidden sm:inline px-1.5 py-0.5 rounded font-mono text-[10px] border ${
                isDark
                  ? "bg-[#16181f] border-[#262934] text-zinc-500"
                  : "bg-zinc-50 border-zinc-200 text-zinc-400"
              }`}
            >
              Ctrl K
            </kbd>
          </button>

          {/* Theme Toggle */}
          <button
            onClick={toggleTheme}
            title={isDark ? "Switch to light mode" : "Switch to dark mode"}
            aria-label="Toggle theme"
            className={`w-8 h-8 rounded-md border flex items-center justify-center transition cursor-pointer ${
              isDark
                ? "bg-[#111217] border-[#20222b] text-zinc-400 hover:text-zinc-100 hover:border-[#2e313d]"
                : "bg-white border-zinc-200 text-zinc-500 hover:text-zinc-900 hover:border-zinc-300"
            }`}
          >
            {isDark ? (
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                <circle cx="12" cy="12" r="4" />
                <path strokeLinecap="round" d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
              </svg>
            ) : (
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                <path strokeLinecap="round" strokeLinejoin="round" d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z" />
              </svg>
            )}
          </button>

          {/* Account Menu */}
          <div className="relative" ref={menuRef}>
            <button
              onClick={() => setDropdownOpen(!dropdownOpen)}
              className={`h-8 pl-1.5 pr-2 rounded-md border flex items-center gap-1.5 transition cursor-pointer ${
                isDark
                  ? "bg-[#111217] border-[#20222b] hover:border-[#2e313d]"
                  : "bg-white border-zinc-200 hover:border-zinc-300"
              }`}
            >
              <img src={logo} alt="Account" className="w-5 h-5 rounded object-cover" />
              <svg
                className={`w-3.5 h-3.5 ${isDark ? "text-zinc-500" : "text-zinc-400"}`}
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <path strokeLinecap="round" strokeLinejoin="round" d="M19 9l-7 7-7-7" />
              </svg>
            </button>

            {dropdownOpen && (
              <div
                className={`absolute right-0 mt-1.5 w-48 rounded-lg border p-1 shadow-xl z-50 ${
                  isDark
                    ? "bg-[#111217] border-[#262934] text-zinc-200"
                    : "bg-white border-zinc-200 text-zinc-900"
                }`}
              >
                <Link to="/settings" className={menuItemCls} onClick={() => setDropdownOpen(false)}>
                  <span>Settings</span>
                </Link>
                <Link to="/data-management" className={menuItemCls} onClick={() => setDropdownOpen(false)}>
                  <span>Storage &amp; Data</span>
                </Link>
                <Link to="/about" className={menuItemCls} onClick={() => setDropdownOpen(false)}>
                  <span>About</span>
                </Link>
                <div className={`border-t my-1 ${isDark ? "border-[#20222b]" : "border-zinc-200"}`} />
                <button
                  onClick={handleLogout}
                  className={`w-full text-left px-3 py-1.5 rounded-md text-[13px] cursor-pointer transition ${
                    isDark ? "text-red-400 hover:bg-red-500/10" : "text-red-600 hover:bg-red-50"
                  }`}
                >
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Centered Command Palette Modal */}
      {paletteOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] px-4 bg-black/60"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setPaletteOpen(false);
          }}
        >
          <div
            className={`w-full max-w-lg rounded-xl border shadow-2xl overflow-hidden ${
              isDark
                ? "bg-[#111217] border-[#262934] text-zinc-100"
                : "bg-white border-zinc-200 text-zinc-900"
            }`}
          >
            <form
              onSubmit={handlePaletteSubmit}
              className={`flex items-center px-3.5 border-b ${
                isDark ? "border-[#20222b]" : "border-zinc-200"
              }`}
            >
              <svg className="w-4 h-4 text-zinc-500 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="7" />
                <path strokeLinecap="round" d="M21 21l-4.35-4.35" />
              </svg>
              <input
                ref={paletteInputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Type a username, email, domain, IP, CVE, or page..."
                className={`w-full bg-transparent px-3 py-3 text-sm focus:outline-none ${
                  isDark ? "text-zinc-100 placeholder-zinc-500" : "text-zinc-900 placeholder-zinc-400"
                }`}
              />
              <kbd
                className={`px-1.5 py-0.5 rounded font-mono text-[10px] border shrink-0 ${
                  isDark
                    ? "bg-[#16181f] border-[#262934] text-zinc-500"
                    : "bg-zinc-50 border-zinc-200 text-zinc-400"
                }`}
              >
                ESC
              </kbd>
            </form>

            <div className="max-h-80 overflow-y-auto p-1.5 space-y-1">
              {detected && (
                <div className="pb-1.5 mb-1 border-b border-zinc-800/60">
                  <div className="px-2.5 py-1 text-[11px] font-medium text-zinc-500">
                    Run Lookup
                  </div>
                  <button
                    onClick={() => go(detected.route)}
                    className={`w-full flex items-center justify-between px-2.5 py-2 rounded-md text-left text-[13px] cursor-pointer transition ${
                      isDark ? "bg-white/[0.06] hover:bg-white/[0.1]" : "bg-zinc-100 hover:bg-zinc-200/70"
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-medium border ${
                          isDark
                            ? "bg-[#16181f] border-[#2e313d] text-zinc-300"
                            : "bg-white border-zinc-300 text-zinc-700"
                        }`}
                      >
                        {detected.kind}
                      </span>
                      <span className="font-mono truncate">{query.trim()}</span>
                    </div>
                    <span className="text-[11px] text-zinc-400 shrink-0 ml-2">
                      {detected.description}
                    </span>
                  </button>
                  {detected.altRoute && (
                    <button
                      onClick={() => go(detected.altRoute)}
                      className={`w-full flex items-center justify-between px-2.5 py-1.5 mt-0.5 rounded-md text-left text-[12px] cursor-pointer transition ${
                        isDark ? "hover:bg-white/[0.05] text-zinc-300" : "hover:bg-zinc-100 text-zinc-700"
                      }`}
                    >
                      <span className="font-mono truncate">{query.trim()}</span>
                      <span className="text-[11px] text-zinc-500">Infrastructure Recon</span>
                    </button>
                  )}
                </div>
              )}

              <div className="px-2.5 py-1 text-[11px] font-medium text-zinc-500">
                Navigation
              </div>
              {matchingPages.map((p) => (
                <button
                  key={p.path}
                  onClick={() => go(p.path)}
                  className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-md text-left text-[13px] cursor-pointer transition ${
                    isDark ? "hover:bg-white/[0.05] text-zinc-200" : "hover:bg-zinc-100 text-zinc-800"
                  }`}
                >
                  <span>{p.label}</span>
                  <span className="text-[11px] text-zinc-500">{p.hint}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </>
  );
};

export default Topbar;
