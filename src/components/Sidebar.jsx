import React, { useState, useContext } from "react";
import { NavLink } from "react-router-dom";
import logo from "../assets/logo.png";
import { ThemeContext } from "../contexts/ThemeContext";

const NAV_GROUPS = [
  {
    section: "Overview",
    items: [
      {
        to: "/dashboard",
        label: "Command Center",
        icon: (
          <>
            <rect x="3" y="3" width="7" height="7" rx="1.5" />
            <rect x="14" y="3" width="7" height="7" rx="1.5" />
            <rect x="3" y="14" width="7" height="7" rx="1.5" />
            <rect x="14" y="14" width="7" height="7" rx="1.5" />
          </>
        ),
      },
    ],
  },
  {
    section: "Recon & OSINT",
    items: [
      {
        to: "/recon",
        label: "Recon Suite",
        badge: "KEYLESS",
        icon: (
          <>
            <circle cx="11" cy="11" r="7" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M11 8v6M8 11h6" />
          </>
        ),
      },
      {
        to: "/datacollection",
        label: "Data Collection",
        icon: (
          <>
            <path strokeLinecap="round" strokeLinejoin="round" d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
            <polyline points="7 10 12 15 17 10" strokeLinecap="round" strokeLinejoin="round" />
            <line x1="12" y1="15" x2="12" y2="3" strokeLinecap="round" strokeLinejoin="round" />
          </>
        ),
      },
      {
        to: "/datacorrelation",
        label: "Data Correlation",
        icon: (
          <>
            <circle cx="6" cy="6" r="3" />
            <circle cx="18" cy="18" r="3" />
            <circle cx="18" cy="6" r="3" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M8.59 7.41L15.42 16.59M15 6H9" />
          </>
        ),
      },
      {
        to: "/node-visualization",
        label: "Entity Graph",
        icon: (
          <>
            <circle cx="12" cy="12" r="2.5" />
            <circle cx="5" cy="6" r="2" />
            <circle cx="19" cy="6" r="2" />
            <circle cx="5" cy="18" r="2" />
            <circle cx="19" cy="18" r="2" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M6.8 7.4L10.1 10.3M17.2 7.4L13.9 10.3M6.8 16.6L10.1 13.7M17.2 16.6L13.9 13.7" />
          </>
        ),
      },
    ],
  },
  {
    section: "Threat Intel",
    items: [
      {
        to: "/intelligence",
        label: "Threat Intel",
        icon: (
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"
          />
        ),
      },
      {
        to: "/data-preview",
        label: "Data Preview",
        icon: (
          <>
            <rect x="3" y="4" width="18" height="16" rx="2" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M3 10h18M9 10v10" />
          </>
        ),
      },
      {
        to: "/reports",
        label: "Reports",
        icon: (
          <>
            <path strokeLinecap="round" strokeLinejoin="round" d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" />
            <polyline points="14 2 14 8 20 8" strokeLinecap="round" strokeLinejoin="round" />
            <line x1="8" y1="13" x2="16" y2="13" strokeLinecap="round" strokeLinejoin="round" />
            <line x1="8" y1="17" x2="13" y2="17" strokeLinecap="round" strokeLinejoin="round" />
          </>
        ),
      },
    ],
  },
  {
    section: "System",
    items: [
      {
        to: "/settings",
        label: "Settings",
        icon: (
          <>
            <circle cx="12" cy="12" r="3" />
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09a1.65 1.65 0 00-1-1.51 1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09a1.65 1.65 0 001.51-1 1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06a1.65 1.65 0 001.82.33h.01a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82v.01a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z"
            />
          </>
        ),
      },
      {
        to: "/about",
        label: "About",
        icon: (
          <>
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="16" x2="12" y2="12" strokeLinecap="round" />
            <line x1="12" y1="8" x2="12.01" y2="8" strokeLinecap="round" />
          </>
        ),
      },
    ],
  },
];

const Sidebar = () => {
  const [collapsed, setCollapsed] = useState(false);
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  return (
    <aside
      className={`${
        collapsed ? "w-[74px]" : "w-64"
      } shrink-0 flex flex-col h-screen transition-all duration-200 border-r select-none ${
        isDark
          ? "bg-[#080d1a]/95 border-slate-800/80 text-slate-100"
          : "bg-white/95 border-slate-200 text-slate-900"
      }`}
    >
      {/* Brand Header */}
      <div
        className={`flex items-center ${
          collapsed ? "justify-center px-2" : "justify-between px-4"
        } h-16 border-b ${isDark ? "border-slate-800/70" : "border-slate-200/80"}`}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={`w-9 h-9 rounded-xl p-0.5 shrink-0 flex items-center justify-center ring-1 ${
              isDark
                ? "bg-gradient-to-br from-blue-500/25 to-cyan-500/15 ring-cyan-400/30 shadow-[0_0_18px_rgba(14,165,233,0.22)]"
                : "bg-blue-50 ring-blue-200"
            }`}
          >
            <img src={logo} alt="ShadowHorn" className="w-7 h-7 rounded-lg object-cover" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="font-display font-bold text-base tracking-tight truncate">
                  ShadowHorn
                </span>
                <span
                  className={`px-1.5 py-0.5 text-[9px] font-mono font-semibold rounded border ${
                    isDark
                      ? "bg-cyan-500/10 text-cyan-300 border-cyan-500/30"
                      : "bg-blue-50 text-blue-700 border-blue-200"
                  }`}
                >
                  v1.2
                </span>
              </div>
              <p className={`text-[10px] tracking-wide uppercase ${isDark ? "text-slate-500" : "text-slate-400"}`}>
                OSINT &amp; CTI Suite
              </p>
            </div>
          )}
        </div>

        {!collapsed && (
          <button
            aria-label="Collapse sidebar"
            title="Collapse sidebar"
            onClick={() => setCollapsed(true)}
            className={`p-1.5 rounded-lg transition cursor-pointer ${
              isDark
                ? "text-slate-400 hover:text-white hover:bg-white/5"
                : "text-slate-500 hover:text-slate-900 hover:bg-slate-100"
            }`}
          >
            <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path strokeLinecap="round" strokeLinejoin="round" d="M15 19l-7-7 7-7" />
            </svg>
          </button>
        )}
      </div>

      {collapsed && (
        <div className="flex justify-center py-2 border-b border-transparent">
          <button
            aria-label="Expand sidebar"
            title="Expand sidebar"
            onClick={() => setCollapsed(false)}
            className={`p-1.5 rounded-lg transition cursor-pointer ${
              isDark
                ? "text-slate-400 hover:text-white hover:bg-white/5"
                : "text-slate-500 hover:text-slate-900 hover:bg-slate-100"
            }`}
          >
            <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path strokeLinecap="round" strokeLinejoin="round" d="M9 5l7 7-7 7" />
            </svg>
          </button>
        </div>
      )}

      {/* Navigation Groups */}
      <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-5">
        {NAV_GROUPS.map((group) => (
          <div key={group.section}>
            {!collapsed && (
              <div
                className={`px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-[0.12em] ${
                  isDark ? "text-slate-500" : "text-slate-400"
                }`}
              >
                {group.section}
              </div>
            )}
            <div className="space-y-1">
              {group.items.map(({ to, label, icon, badge }) => (
                <NavLink
                  key={to}
                  to={to}
                  title={collapsed ? label : undefined}
                  className={({ isActive }) =>
                    `group relative flex items-center ${
                      collapsed ? "justify-center px-2" : "px-3"
                    } py-2 rounded-xl text-[13px] font-medium transition-all duration-150 ${
                      isActive
                        ? isDark
                          ? "bg-gradient-to-r from-blue-600/20 via-cyan-500/10 to-transparent text-cyan-300 ring-1 ring-cyan-500/25 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
                          : "bg-blue-50 text-blue-700 ring-1 ring-blue-200"
                        : isDark
                        ? "text-slate-400 hover:text-slate-100 hover:bg-white/[0.04]"
                        : "text-slate-600 hover:text-slate-900 hover:bg-slate-100"
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      {isActive && (
                        <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full bg-gradient-to-b from-cyan-400 to-blue-500" />
                      )}
                      <svg
                        xmlns="http://www.w3.org/2000/svg"
                        className={`h-[18px] w-[18px] shrink-0 transition-colors ${
                          isActive
                            ? isDark
                              ? "text-cyan-400"
                              : "text-blue-600"
                            : isDark
                            ? "text-slate-400 group-hover:text-slate-200"
                            : "text-slate-500 group-hover:text-slate-800"
                        }`}
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.9"
                      >
                        {icon}
                      </svg>
                      {!collapsed && (
                        <>
                          <span className="ml-3 flex-1 truncate">{label}</span>
                          {badge && (
                            <span
                              className={`px-1.5 py-0.5 text-[9px] font-mono font-bold rounded-md border ${
                                isDark
                                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                                  : "bg-emerald-50 text-emerald-700 border-emerald-200"
                              }`}
                            >
                              {badge}
                            </span>
                          )}
                        </>
                      )}
                    </>
                  )}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      {/* Bottom Engine Badge */}
      {!collapsed && (
        <div
          className={`p-3 m-2.5 rounded-xl border text-[11px] ${
            isDark
              ? "bg-slate-900/70 border-slate-800/80 text-slate-400"
              : "bg-slate-50 border-slate-200 text-slate-600"
          }`}
        >
          <div className="flex items-center justify-between mb-1">
            <span className="font-semibold text-xs flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-400 sh-pulse-dot" />
              <span className={isDark ? "text-slate-200" : "text-slate-800"}>Keyless Engine</span>
            </span>
            <span className="font-mono text-[10px] text-cyan-400">126+ Sites</span>
          </div>
          <p className="text-[10px] leading-relaxed opacity-80">
            Press <kbd className={`px-1 py-0.5 rounded font-mono text-[9px] border ${isDark ? "bg-slate-800 border-slate-700 text-slate-200" : "bg-white border-slate-300 text-slate-700"}`}>Ctrl+K</kbd> anywhere to pivot instantly.
          </p>
        </div>
      )}
    </aside>
  );
};

export default Sidebar;
