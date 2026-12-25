import React, { useState, useEffect, useContext, useCallback } from "react";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const OSINT_SOURCES = [
  "Username Hunter",
  "Email Intel",
  "Domain Recon",
  "GitHub",
  "Twitter",
  "Reddit",
  "Medium",
  "StackOverflow",
  "Snapchat",
  "ProfileOSINT",
  "Search Engines",
  "BreachDirectory",
  "Compromise Check",
];

const DataManagement = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [stats, setStats] = useState(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [investigations, setInvestigations] = useState([]);
  const [tiHistory, setTiHistory] = useState([]);
  const [identifiers, setIdentifiers] = useState([]);
  const [savedCases, setSavedCases] = useState([]);

  const [statusMessage, setStatusMessage] = useState("");
  const [statusType, setStatusType] = useState("info");
  const [actionLoading, setActionLoading] = useState(false);

  const [showConfirm, setShowConfirm] = useState(false);
  const [confirmAction, setConfirmAction] = useState(null);
  const [confirmText, setConfirmText] = useState("");
  const [confirmError, setConfirmError] = useState("");

  const [selectedOsint, setSelectedOsint] = useState({});
  const [selectedIdentifier, setSelectedIdentifier] = useState("");
  const [selectedInvs, setSelectedInvs] = useState({});
  const [selectedIocs, setSelectedIocs] = useState({});

  const flash = (msg, type = "success") => {
    setStatusMessage(msg);
    setStatusType(type);
    setTimeout(() => setStatusMessage(""), 5000);
  };

  const refreshAll = useCallback(async () => {
    setStatsLoading(true);
    try {
      const [sRes, invRes, tiRes, idRes, caseRes] = await Promise.all([
        authFetch("/api/data-stats"),
        authFetch("/api/investigations"),
        authFetch("/api/threat-intel/history?limit=200"),
        authFetch("/api/list-identifiers"),
        authFetch("/api/cases?limit=100"),
      ]);
      const [sData, invData, tiData, idData, caseData] = await Promise.all([
        sRes.json().catch(() => ({})),
        invRes.json().catch(() => ({})),
        tiRes.json().catch(() => ({})),
        idRes.json().catch(() => ({})),
        caseRes.json().catch(() => ({})),
      ]);
      if (!sData.error) setStats(sData);
      setInvestigations(invData.investigations || []);
      setTiHistory(tiData.history || []);
      setIdentifiers(idData.identifiers || []);
      setSavedCases(caseData.cases || []);
    } finally {
      setStatsLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const runCleanup = async (payload) => {
    setActionLoading(true);
    try {
      const res = await authFetch("/api/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (data?.status === "success") {
        const d = data.details || {};
        const parts = [];
        const colTotal = Object.values(d.collections || {}).reduce((a, b) => a + (typeof b === "number" ? b : 0), 0);
        if (colTotal) parts.push(`${colTotal} OSINT records`);
        if (d.correlations) parts.push(`${d.correlations} correlations`);
        if (d.files_removed) parts.push(`${d.files_removed} files`);
        if (d.threat_intel) parts.push(`${d.threat_intel} IOC lookups`);
        if (d.investigations) parts.push(`${d.investigations} investigations`);
        if (d.cve_lookups) parts.push(`${d.cve_lookups} CVE lookups`);
        flash(parts.length ? `Deleted: ${parts.join(", ")}` : "Cleanup complete (no matching records).");
        refreshAll();
      } else {
        flash(data?.error || "Cleanup completed with warnings.", "error");
      }
    } catch {
      flash("Unable to complete cleanup operation.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  const openConfirm = (action) => {
    setConfirmAction(() => action);
    setConfirmText("");
    setConfirmError("");
    setShowConfirm(true);
  };

  const executeConfirm = () => {
    if (confirmText.trim().toLowerCase() !== "confirm") {
      setConfirmError('Type "confirm" to proceed.');
      return;
    }
    setShowConfirm(false);
    if (confirmAction) confirmAction();
  };

  const totalOsint = stats ? Object.values(stats.osint || {}).reduce((a, b) => a + b, 0) : 0;
  const totalAll =
    totalOsint +
    (stats?.correlations || 0) +
    (stats?.files || 0) +
    (stats?.threat_intel || 0) +
    (stats?.investigations || 0) +
    (stats?.cve_lookups || 0);

  const handleDeleteSelectedOsint = () => {
    const names = Object.keys(selectedOsint).filter((k) => selectedOsint[k]);
    if (!names.length) return flash("Select at least one data category.", "error");
    const hasSource = names.some((k) => !k.startsWith("_"));
    const payload = {
      collections: hasSource,
      correlations: !!selectedOsint._correlations,
      files: !!selectedOsint._files,
      identifier: selectedIdentifier || "",
      confirm_all: !selectedIdentifier,
    };
    openConfirm(() => runCleanup(payload));
  };

  const handleDeleteProfile = () => {
    if (!selectedIdentifier) return flash("Select a profile first.", "error");
    openConfirm(() => runCleanup({ collections: true, correlations: true, files: true, identifier: selectedIdentifier }));
  };

  const handleDeleteSelectedInvs = () => {
    const ids = Object.keys(selectedInvs).filter((k) => selectedInvs[k]);
    if (!ids.length) return flash("Select at least one investigation.", "error");
    openConfirm(() => runCleanup({ investigations: true, threat_intel: true, investigation_ids: ids }));
  };

  const handleDeleteSelectedIocs = () => {
    const vals = Object.keys(selectedIocs).filter((k) => selectedIocs[k]);
    if (!vals.length) return flash("Select at least one IOC.", "error");
    openConfirm(() => runCleanup({ threat_intel: true, ioc_values: vals }));
  };

  const handleNukeAll = () => {
    openConfirm(() =>
      runCleanup({
        collections: true,
        correlations: true,
        files: true,
        threat_intel: true,
        investigations: true,
        cve_lookups: true,
        confirm_all: true,
      })
    );
  };

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = isDark
    ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
    : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500";
  const secondaryBtnCls = isDark
    ? "h-8 px-3 rounded-md border bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27] text-[12px] font-medium cursor-pointer transition"
    : "h-8 px-3 rounded-md border bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50 text-[12px] font-medium cursor-pointer transition";
  const dangerBtnCls =
    "h-8 px-3 rounded-md border border-red-500/30 bg-red-500/10 text-red-400 hover:bg-red-500/20 text-[12px] font-medium cursor-pointer transition disabled:opacity-40";

  const CheckboxRow = ({ checked, onChange, label, sub, count }) => (
    <label
      className={`flex items-center justify-between gap-3 px-3 py-2 rounded-md border cursor-pointer transition text-[13px] ${
        checked
          ? isDark
            ? "bg-white/[0.06] border-zinc-600"
            : "bg-zinc-100 border-zinc-400"
          : `${borderCls} ${isDark ? "hover:bg-white/[0.03]" : "hover:bg-zinc-50"}`
      }`}
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <input type="checkbox" checked={checked} onChange={onChange} className="h-3.5 w-3.5 accent-zinc-100" />
        <div className="min-w-0">
          <div className="font-medium truncate">{label}</div>
          {sub && <div className={`text-[11px] truncate ${mutedCls}`}>{sub}</div>}
        </div>
      </div>
      {count !== undefined && <span className={`font-mono text-[11px] tabular-nums shrink-0 ${mutedCls}`}>{count}</span>}
    </label>
  );

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto space-y-6 pb-10">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Storage &amp; Data</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Inspect and manage MongoDB collections, saved cases, result files, and cached threat intel.
              </p>
            </div>
            <button onClick={refreshAll} className={secondaryBtnCls}>
              Refresh
            </button>
          </div>

          {statusMessage && (
            <div
              className={`px-3.5 py-2.5 rounded-md border text-[13px] ${
                statusType === "success"
                  ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-400"
                  : "bg-red-500/10 border-red-500/25 text-red-400"
              }`}
            >
              {statusMessage}
            </div>
          )}

          {/* Unified 6-Column Storage Stats */}
          <div className={`app-surface rounded-lg grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x ${divideCls}`}>
            {[
              { label: "OSINT Records", value: totalOsint },
              { label: "Saved Cases", value: savedCases.length },
              { label: "Correlations", value: stats?.correlations || 0 },
              { label: "Result Files", value: stats?.files || 0 },
              { label: "TI Lookups", value: stats?.threat_intel || 0 },
              { label: "CVE Cache", value: stats?.cve_lookups || 0 },
            ].map((c) => (
              <div key={c.label} className="p-3.5">
                <div className={`text-[11px] font-medium ${mutedCls}`}>{c.label}</div>
                <div className="text-xl font-semibold tabular-nums mt-1">
                  {statsLoading ? "—" : c.value.toLocaleString()}
                </div>
              </div>
            ))}
          </div>

          {/* OSINT Storage Section */}
          <div className="app-surface rounded-lg">
            <div className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-3 ${borderCls}`}>
              <div>
                <h2 className="text-[14px] font-semibold">OSINT &amp; Recon Collections</h2>
                <p className={`text-[12px] ${mutedCls}`}>{totalOsint} total documents</p>
              </div>
              <select
                value={selectedIdentifier}
                onChange={(e) => setSelectedIdentifier(e.target.value)}
                className={`h-8 px-2.5 rounded-md border text-[12px] max-w-xs focus:outline-none ${inputCls}`}
              >
                <option value="">Scope: All profiles</option>
                {identifiers.map((id) => (
                  <option key={id.identifier} value={id.identifier}>
                    {id.identifier} ({id.platforms?.length || 0} sources)
                  </option>
                ))}
              </select>
            </div>

            <div className="p-4 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {OSINT_SOURCES.map((src) => (
                  <CheckboxRow
                    key={src}
                    checked={!!selectedOsint[src]}
                    onChange={(e) => setSelectedOsint((p) => ({ ...p, [src]: e.target.checked }))}
                    label={src}
                    count={stats?.osint?.[src] ?? "—"}
                  />
                ))}
                <CheckboxRow
                  checked={!!selectedOsint._correlations}
                  onChange={(e) => setSelectedOsint((p) => ({ ...p, _correlations: e.target.checked }))}
                  label="Correlation Results"
                  count={stats?.correlations ?? "—"}
                />
                <CheckboxRow
                  checked={!!selectedOsint._files}
                  onChange={(e) => setSelectedOsint((p) => ({ ...p, _files: e.target.checked }))}
                  label="Disk Result Files"
                  count={stats?.files ?? "—"}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button onClick={handleDeleteSelectedOsint} disabled={actionLoading} className={dangerBtnCls}>
                  Delete Selected
                </button>
                {selectedIdentifier && (
                  <button onClick={handleDeleteProfile} disabled={actionLoading} className={dangerBtnCls}>
                    Delete Profile: {selectedIdentifier}
                  </button>
                )}
                <button
                  onClick={() => {
                    const all = { _correlations: true, _files: true };
                    OSINT_SOURCES.forEach((s) => (all[s] = true));
                    setSelectedOsint(all);
                  }}
                  className={secondaryBtnCls}
                >
                  Select All
                </button>
                <button onClick={() => setSelectedOsint({})} className={secondaryBtnCls}>
                  Clear
                </button>
              </div>
            </div>
          </div>

          {/* Threat Intel Storage */}
          <div className="app-surface rounded-lg">
            <div className={`px-4 py-3 border-b ${borderCls}`}>
              <h2 className="text-[14px] font-semibold">Threat Intelligence Cache</h2>
            </div>
            <div className="p-4 grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="space-y-3">
                <div className="text-[13px] font-medium">CTI Investigations ({investigations.length})</div>
                {investigations.length === 0 ? (
                  <p className={`text-[12px] ${mutedCls}`}>No CTI investigations stored.</p>
                ) : (
                  <>
                    <div className="space-y-1.5 max-h-48 overflow-y-auto">
                      {investigations.map((inv) => (
                        <CheckboxRow
                          key={inv.id}
                          checked={!!selectedInvs[inv.id]}
                          onChange={(e) => setSelectedInvs((p) => ({ ...p, [inv.id]: e.target.checked }))}
                          label={inv.name}
                          sub={inv.status || "active"}
                          count={inv.ioc_count || 0}
                        />
                      ))}
                    </div>
                    <button onClick={handleDeleteSelectedInvs} disabled={actionLoading} className={dangerBtnCls}>
                      Delete Selected Investigations
                    </button>
                  </>
                )}
              </div>

              <div className="space-y-3">
                <div className="text-[13px] font-medium">Cached IOC Lookups ({tiHistory.length})</div>
                {tiHistory.length === 0 ? (
                  <p className={`text-[12px] ${mutedCls}`}>No IOC lookups stored.</p>
                ) : (
                  <>
                    <div className="space-y-1.5 max-h-48 overflow-y-auto">
                      {tiHistory.map((ioc) => (
                        <CheckboxRow
                          key={ioc.ioc}
                          checked={!!selectedIocs[ioc.ioc]}
                          onChange={(e) => setSelectedIocs((p) => ({ ...p, [ioc.ioc]: e.target.checked }))}
                          label={ioc.ioc}
                          sub={`${(ioc.ioc_type || "ioc").toUpperCase()} · Score ${ioc.threat_score?.score ?? 0}`}
                        />
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button onClick={handleDeleteSelectedIocs} disabled={actionLoading} className={dangerBtnCls}>
                        Delete Selected IOCs
                      </button>
                      {(stats?.cve_lookups || 0) > 0 && (
                        <button
                          onClick={() => openConfirm(() => runCleanup({ cve_lookups: true, confirm_all: true }))}
                          disabled={actionLoading}
                          className={dangerBtnCls}
                        >
                          Clear CVE Cache ({stats.cve_lookups})
                        </button>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Danger Zone */}
          <div className="rounded-lg border border-red-500/30 bg-red-500/[0.04] p-4 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-[14px] font-semibold text-red-400">Danger Zone</h2>
              <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                Permanently remove all OSINT records, correlations, result files, and CTI caches ({totalAll.toLocaleString()} records).
              </p>
            </div>
            <button onClick={handleNukeAll} disabled={actionLoading} className={dangerBtnCls}>
              Delete All Data
            </button>
          </div>
        </div>
      </div>

      {/* Confirm Modal */}
      {showConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div className="app-surface rounded-lg p-5 w-full max-w-md space-y-4 shadow-2xl">
            <h3 className="text-[15px] font-semibold">Confirm permanent deletion</h3>
            <p className={`text-[13px] ${mutedCls}`}>
              This action cannot be undone. Type <span className="font-mono text-red-400">confirm</span> to continue.
            </p>
            <input
              type="text"
              value={confirmText}
              onChange={(e) => {
                setConfirmText(e.target.value);
                if (confirmError) setConfirmError("");
              }}
              onKeyDown={(e) => e.key === "Enter" && executeConfirm()}
              placeholder="confirm"
              autoFocus
              className={`w-full h-9 px-3 rounded-md border font-mono text-[13px] focus:outline-none ${inputCls}`}
            />
            {confirmError && <p className="text-[12px] text-red-400">{confirmError}</p>}
            <div className="flex justify-end gap-2">
              <button onClick={() => setShowConfirm(false)} className={secondaryBtnCls}>
                Cancel
              </button>
              <button
                onClick={executeConfirm}
                disabled={actionLoading}
                className="h-8 px-4 rounded-md bg-red-600 hover:bg-red-500 text-white text-[12px] font-medium cursor-pointer transition"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default DataManagement;
