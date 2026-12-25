import React, { useState, useContext } from "react";
import { NavLink } from "react-router-dom";
import logo from "../assets/logo.png";
import { ThemeContext } from "../contexts/ThemeContext";

const NAV_GROUPS = [
  {
    section: "Workspace",
    items: [
      {
        to: "/dashboard",
        label: "Overview",
        icon: (
          <>
            <rect x="3" y="3" width="7" height="7" rx="1" />
            <rect x="14" y="3" width="7" height="7" rx="1" />
            <rect x="3" y="14" width="7" height="7" rx="1" />
            <rect x="14" y="14" width="7" height="7" rx="1" />
          </>
        ),
      },
      {
        to: "/profiler",
        label: "Target Profiler",
        icon: (
          <>
            <path strokeLinecap="round" strokeLinejoin="round" d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2" />
            <circle cx="12" cy="7" r="4" />
          </>
        ),
      },
      {
        to: "/recon",
        label: "Recon",
        icon: (
          <>
            <circle cx="11" cy="11" r="7" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35" />
          </>
        ),
      },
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
        to: "/node-visualization",
        label: "Entity Graph",
        icon: (
          <>
            <circle cx="12" cy="12" r="2.2" />
            <circle cx="5" cy="6" r="1.8" />
            <circle cx="19" cy="6" r="1.8" />
            <circle cx="5" cy="18" r="1.8" />
            <circle cx="19" cy="18" r="1.8" />
            <path strokeLinecap="round" d="M6.6 7.3L10.2 10.4M17.4 7.3L13.8 10.4M6.6 16.7L10.2 13.6M17.4 16.7L13.8 13.6" />
          </>
        ),
      },
    ],
  },
  {
    section: "Investigations",
    items: [
      {
        to: "/datacollection",
        label: "Collection",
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
        label: "Correlation",
        icon: (
          <>
            <circle cx="6" cy="6" r="2.5" />
            <circle cx="18" cy="18" r="2.5" />
            <circle cx="18" cy="6" r="2.5" />
            <path strokeLinecap="round" d="M8.2 7.2L15.8 16.8M15.5 6H8.5" />
          </>
        ),
      },
      {
        to: "/data-preview",
        label: "Data Explorer",
        icon: (
          <>
            <rect x="3" y="4" width="18" height="16" rx="2" />
            <path strokeLinecap="round" d="M3 10h18M9 10v10" />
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
            <line x1="8" y1="13" x2="16" y2="13" strokeLinecap="round" />
            <line x1="8" y1="17" x2="13" y2="17" strokeLinecap="round" />
          </>
        ),
      },
    ],
  },
  {
    section: "System",
    items: [
      {
        to: "/data-management",
        label: "Storage",
        icon: (
          <>
            <ellipse cx="12" cy="5" rx="7" ry="3" />
            <path d="M5 12c0 1.66 3.13 3 7 3s7-1.34 7-3" />
            <path d="M5 5v14c0 1.66 3.13 3 7 3s7-1.34 7-3V5" />
          </>
        ),
      },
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
        collapsed ? "w-[60px]" : "w-[232px]"
      } shrink-0 flex flex-col h-screen transition-[width] duration-150 border-r select-none ${
        isDark
          ? "bg-[#0d0e12] border-[#20222b] text-zinc-200"
          : "bg-white border-zinc-200 text-zinc-900"
      }`}
    >
      {/* Brand Row */}
      <div
        className={`h-14 flex items-center ${
          collapsed ? "justify-center px-2" : "justify-between px-3.5"
        } border-b ${isDark ? "border-[#20222b]" : "border-zinc-200"}`}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <img
            src={logo}
            alt="ShadowHorn"
            className="w-6 h-6 rounded-md object-cover shrink-0"
          />
          {!collapsed && (
            <span className="font-semibold text-[14px] tracking-tight truncate">
              ShadowHorn
            </span>
          )}
        </div>

        {!collapsed && (
          <button
            aria-label="Collapse sidebar"
            title="Collapse sidebar"
            onClick={() => setCollapsed(true)}
            className={`p-1 rounded-md transition cursor-pointer ${
              isDark
                ? "text-zinc-500 hover:text-zinc-200 hover:bg-white/[0.06]"
                : "text-zinc-400 hover:text-zinc-800 hover:bg-zinc-100"
            }`}
          >
            <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
              <rect x="3" y="3" width="18" height="18" rx="2" />
              <line x1="9" y1="3" x2="9" y2="21" />
            </svg>
          </button>
        )}
      </div>

      {collapsed && (
        <div className="flex justify-center pt-2">
          <button
            aria-label="Expand sidebar"
            title="Expand sidebar"
            onClick={() => setCollapsed(false)}
            className={`p-1.5 rounded-md transition cursor-pointer ${
              isDark
                ? "text-zinc-500 hover:text-zinc-200 hover:bg-white/[0.06]"
                : "text-zinc-400 hover:text-zinc-800 hover:bg-zinc-100"
            }`}
          >
            <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
              <rect x="3" y="3" width="18" height="18" rx="2" />
              <line x1="9" y1="3" x2="9" y2="21" />
            </svg>
          </button>
        </div>
      )}

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto px-2 py-3 space-y-5">
        {NAV_GROUPS.map((group) => (
          <div key={group.section}>
            {!collapsed && (
              <div
                className={`px-2.5 mb-1.5 text-[11px] font-medium ${
                  isDark ? "text-zinc-500" : "text-zinc-400"
                }`}
              >
                {group.section}
              </div>
            )}
            <div className="space-y-0.5">
              {group.items.map(({ to, label, icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  title={collapsed ? label : undefined}
                  className={({ isActive }) =>
                    `flex items-center ${
                      collapsed ? "justify-center px-2" : "px-2.5"
                    } py-1.5 rounded-md text-[13px] transition-colors ${
                      isActive
                        ? isDark
                          ? "bg-white/[0.08] text-zinc-100 font-medium"
                          : "bg-zinc-100 text-zinc-950 font-medium"
                        : isDark
                        ? "text-zinc-400 hover:text-zinc-100 hover:bg-white/[0.04]"
                        : "text-zinc-600 hover:text-zinc-950 hover:bg-zinc-100/70"
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <svg
                        xmlns="http://www.w3.org/2000/svg"
                        className={`h-4 w-4 shrink-0 ${
                          isActive
                            ? isDark
                              ? "text-zinc-100"
                              : "text-zinc-900"
                            : isDark
                            ? "text-zinc-500"
                            : "text-zinc-400"
                        }`}
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.75"
                      >
                        {icon}
                      </svg>
                      {!collapsed && <span className="ml-2.5 truncate">{label}</span>}
                    </>
                  )}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      {/* Quiet Version Footer */}
      {!collapsed && (
        <div
          className={`px-3.5 py-2.5 border-t flex items-center justify-between text-[11px] ${
            isDark ? "border-[#20222b] text-zinc-500" : "border-zinc-200 text-zinc-400"
          }`}
        >
          <span>Local Workspace</span>
          <span className="font-mono">v1.2</span>
        </div>
      )}
    </aside>
  );
};

export default Sidebar;
