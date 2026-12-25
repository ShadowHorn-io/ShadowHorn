import React, { useEffect, useState, useContext } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const DataPreview = () => {
  const navigate = useNavigate();
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [identifiers, setIdentifiers] = useState([]);
  const [selectedIdentifier, setSelectedIdentifier] = useState("");
  const [osintData, setOsintData] = useState(null);
  const [correlationData, setCorrelationData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copiedKey, setCopiedKey] = useState("");

  useEffect(() => {
    authFetch("/api/list-identifiers")
      .then((res) => res.json())
      .then((data) => {
        if (data.identifiers) {
          setIdentifiers(data.identifiers);
          if (data.identifiers.length > 0) {
            setSelectedIdentifier(data.identifiers[0].identifier);
          }
        }
      })
      .catch(() => setError("Failed to load identifiers"));
  }, []);

  const loadPreviewData = async () => {
    if (!selectedIdentifier) {
      setError("Select a profile first");
      return;
    }
    setLoading(true);
    setError("");
    setOsintData(null);
    setCorrelationData(null);

    try {
      const [osintRes, corrRes] = await Promise.all([
        authFetch(`/api/get-osint-data/${encodeURIComponent(selectedIdentifier)}`),
        authFetch(`/api/get-correlation/${encodeURIComponent(selectedIdentifier)}`),
      ]);
      const osintJson = await osintRes.json();
      const corrJson = await corrRes.json();

      if (!osintRes.ok && !corrRes.ok) {
        setError(osintJson.error || corrJson.error || "Failed to load preview data");
        return;
      }
      setOsintData(osintRes.ok ? osintJson : { error: osintJson.error || "No raw OSINT data" });
      setCorrelationData(corrRes.ok ? corrJson : { error: corrJson.error || "No correlation saved yet" });
    } catch {
      setError("Server error while loading preview data");
    } finally {
      setLoading(false);
    }
  };

  const copyJson = (key, data) => {
    const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(""), 1600);
  };

  const downloadJson = (filename, data) => {
    const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = isDark
    ? "bg-[#16181f] border-[#262934] text-zinc-100 focus:border-zinc-500"
    : "bg-white border-zinc-300 text-zinc-900 focus:border-zinc-500";
  const primaryBtnCls = isDark
    ? "bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-40"
    : "bg-zinc-900 text-white hover:bg-zinc-800 disabled:opacity-40";
  const secondaryBtnCls = isDark
    ? "bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27]"
    : "bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50";

  const renderJson = (data) => {
    if (!data) return <p className={`text-[12px] ${mutedCls}`}>Select a profile and click Load Data.</p>;
    return (
      <pre className={`text-[12px] font-mono whitespace-pre-wrap break-words ${isDark ? "text-zinc-300" : "text-zinc-800"}`}>
        {typeof data === "string" ? data : JSON.stringify(data, null, 2)}
      </pre>
    );
  };

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto flex-1 flex flex-col space-y-5 min-h-0 pb-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Data Explorer</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Inspect raw MongoDB collection documents and correlation outputs for any stored identifier.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedIdentifier}
                onChange={(e) => setSelectedIdentifier(e.target.value)}
                className={`h-8 px-2.5 rounded-md border text-[12px] font-mono min-w-[220px] focus:outline-none ${inputCls}`}
              >
                <option value="">Choose identifier...</option>
                {identifiers.map((ident) => (
                  <option key={ident.identifier} value={ident.identifier}>
                    {ident.identifier} ({ident.platforms.length} sources)
                  </option>
                ))}
              </select>
              <button
                onClick={loadPreviewData}
                disabled={loading || !selectedIdentifier}
                className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
              >
                {loading ? "Loading..." : "Load Data"}
              </button>
              {selectedIdentifier && (
                <button
                  onClick={() => navigate(`/node-visualization?seed=${encodeURIComponent(selectedIdentifier)}`)}
                  className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer transition ${secondaryBtnCls}`}
                >
                  Open in Graph &rarr;
                </button>
              )}
            </div>
          </div>

          {error && (
            <div className="px-3.5 py-2.5 rounded-md border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 flex-1 min-h-0">
            {/* Raw OSINT */}
            <div className="app-surface rounded-lg flex flex-col min-h-[340px] overflow-hidden">
              <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                <span className="text-[13px] font-semibold">Raw OSINT Documents</span>
                {osintData && !osintData.error && (
                  <div className="flex items-center gap-1.5">
                    <button onClick={() => copyJson("osint", osintData)} className={`h-7 px-2 rounded border text-[11px] cursor-pointer ${secondaryBtnCls}`}>
                      {copiedKey === "osint" ? "Copied" : "Copy"}
                    </button>
                    <button onClick={() => downloadJson(`${selectedIdentifier}_osint.json`, osintData)} className={`h-7 px-2 rounded border text-[11px] cursor-pointer ${secondaryBtnCls}`}>
                      JSON
                    </button>
                  </div>
                )}
              </div>
              <div className={`flex-1 overflow-auto p-4 ${isDark ? "bg-[#0d0e12]" : "bg-zinc-50"}`}>
                {renderJson(osintData)}
              </div>
            </div>

            {/* Correlation */}
            <div className="app-surface rounded-lg flex flex-col min-h-[340px] overflow-hidden">
              <div className={`px-4 py-2.5 border-b flex items-center justify-between ${borderCls}`}>
                <span className="text-[13px] font-semibold">Correlation Document</span>
                {correlationData && !correlationData.error && (
                  <div className="flex items-center gap-1.5">
                    <button onClick={() => copyJson("corr", correlationData)} className={`h-7 px-2 rounded border text-[11px] cursor-pointer ${secondaryBtnCls}`}>
                      {copiedKey === "corr" ? "Copied" : "Copy"}
                    </button>
                    <button onClick={() => downloadJson(`${selectedIdentifier}_correlation.json`, correlationData)} className={`h-7 px-2 rounded border text-[11px] cursor-pointer ${secondaryBtnCls}`}>
                      JSON
                    </button>
                  </div>
                )}
              </div>
              <div className={`flex-1 overflow-auto p-4 ${isDark ? "bg-[#0d0e12]" : "bg-zinc-50"}`}>
                {renderJson(correlationData)}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default DataPreview;
