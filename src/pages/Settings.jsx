import React, { useState, useEffect, useContext } from "react";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const OSINT_KEYS = [
  { key: "github", label: "GitHub Token", hint: "Optional — raises GitHub API rate limit from 60 to 5,000 req/hr", url: "https://github.com/settings/tokens" },
  { key: "openRouter", label: "OpenRouter API Key", hint: "Optional — cloud LLM correlation & report narratives", url: "https://openrouter.ai/" },
  { key: "twitter", label: "Twitter / X API Key", hint: "Optional — legacy Twitter collector", url: "https://developer.x.com/" },
  { key: "breachDirectory", label: "BreachDirectory API Key", hint: "Optional — paid RapidAPI breach lookup (XposedOrNot works keyless)", url: "https://rapidapi.com/rohan-patra/api/breachdirectory" },
];

const CTI_KEYS = [
  { key: "virusTotal", label: "VirusTotal", hint: "Free tier: 500 lookups/day", url: "https://www.virustotal.com/gui/join-us" },
  { key: "shodan", label: "Shodan", hint: "Optional — InternetDB works keyless for ports & CVEs", url: "https://account.shodan.io/register" },
  { key: "abuseIPDB", label: "AbuseIPDB", hint: "Free tier: 1,000 checks/day", url: "https://www.abuseipdb.com/pricing" },
  { key: "alienVaultOTX", label: "AlienVault OTX", hint: "Free tier: unlimited indicator lookups", url: "https://otx.alienvault.com/api" },
];

const Settings = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [apiKeys, setApiKeys] = useState({
    twitter: "",
    github: "",
    breachDirectory: "",
    openRouter: "",
    virusTotal: "",
    shodan: "",
    abuseIPDB: "",
    alienVaultOTX: "",
  });

  const [isLocked, setIsLocked] = useState(true);
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("success");

  useEffect(() => {
    authFetch("/api/get-keys")
      .then((r) => r.json())
      .then((data) => {
        setApiKeys((prev) => ({ ...prev, ...data }));
        setIsLocked(true);
      })
      .catch(() => {
        setMessage("Failed to load API keys.");
        setMessageType("error");
      });
  }, []);

  const handleChange = (e) => {
    setApiKeys({ ...apiKeys, [e.target.name]: e.target.value });
  };

  const handleSave = async () => {
    try {
      const res = await authFetch("/api/save-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(apiKeys),
      });
      if (!res.ok) throw new Error();
      setIsLocked(true);
      setMessage("API keys saved.");
      setMessageType("success");
      setTimeout(() => setMessage(""), 3000);
    } catch {
      setMessage("Failed to save API keys.");
      setMessageType("error");
      setTimeout(() => setMessage(""), 3000);
    }
  };

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = (locked) =>
    `w-full h-9 px-3 rounded-md border font-mono text-[12px] focus:outline-none transition ${
      isDark
        ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
        : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500"
    } ${locked ? "opacity-55 cursor-not-allowed" : ""}`;
  const primaryBtnCls = isDark
    ? "h-8 px-3.5 rounded-md bg-zinc-100 text-zinc-950 hover:bg-white text-[13px] font-medium cursor-pointer transition"
    : "h-8 px-3.5 rounded-md bg-zinc-900 text-white hover:bg-zinc-800 text-[13px] font-medium cursor-pointer transition";
  const secondaryBtnCls = isDark
    ? "h-8 px-3.5 rounded-md border bg-[#111217] border-[#262934] text-zinc-200 hover:bg-[#1b1e27] text-[13px] font-medium cursor-pointer transition"
    : "h-8 px-3.5 rounded-md border bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50 text-[13px] font-medium cursor-pointer transition";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-4xl w-full mx-auto space-y-6 pb-10">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Settings</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Configure optional API keys. Recon Suite, Entity Graph, InternetDB, CISA KEV, FIRST EPSS, and NVD all work with zero keys.
              </p>
            </div>
            <div className="flex items-center gap-2">
              {!isLocked ? (
                <>
                  <button onClick={() => setIsLocked(true)} className={secondaryBtnCls}>
                    Cancel
                  </button>
                  <button onClick={handleSave} className={primaryBtnCls}>
                    Save Changes
                  </button>
                </>
              ) : (
                <button onClick={() => { setIsLocked(false); setMessage(""); }} className={primaryBtnCls}>
                  Edit Keys
                </button>
              )}
            </div>
          </div>

          {message && (
            <div
              className={`px-3.5 py-2.5 rounded-md border text-[13px] ${
                messageType === "success"
                  ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-400"
                  : "bg-red-500/10 border-red-500/25 text-red-400"
              }`}
            >
              {message}
            </div>
          )}

          {/* OSINT Connectors */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b ${borderCls}`}>
              <h2 className="text-[14px] font-semibold">OSINT &amp; Correlation Connectors</h2>
            </div>
            <div className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-200"}`}>
              {OSINT_KEYS.map(({ key, label, hint, url }) => (
                <div key={key} className="p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
                  <div className="md:col-span-5">
                    <div className="flex items-center gap-2">
                      <label className="text-[13px] font-medium">{label}</label>
                      <a href={url} target="_blank" rel="noopener noreferrer" className="text-[11px] text-blue-400 hover:underline">
                        Get key &nearr;
                      </a>
                    </div>
                    <p className={`text-[12px] mt-0.5 ${mutedCls}`}>{hint}</p>
                  </div>
                  <div className="md:col-span-7">
                    <input
                      type="text"
                      name={key}
                      value={apiKeys[key] || ""}
                      onChange={handleChange}
                      disabled={isLocked}
                      placeholder="Not configured"
                      className={inputCls(isLocked)}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Threat Intelligence Connectors */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b ${borderCls}`}>
              <h2 className="text-[14px] font-semibold">Threat Intelligence Feeds</h2>
              <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                ThreatFox, URLhaus, MalwareBazaar, NVD, CISA KEV, FIRST EPSS, and Shodan InternetDB require no key.
              </p>
            </div>
            <div className={`divide-y ${isDark ? "divide-[#20222b]" : "divide-zinc-200"}`}>
              {CTI_KEYS.map(({ key, label, hint, url }) => (
                <div key={key} className="p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
                  <div className="md:col-span-5">
                    <div className="flex items-center gap-2">
                      <label className="text-[13px] font-medium">{label}</label>
                      <a href={url} target="_blank" rel="noopener noreferrer" className="text-[11px] text-blue-400 hover:underline">
                        Get key &nearr;
                      </a>
                    </div>
                    <p className={`text-[12px] mt-0.5 ${mutedCls}`}>{hint}</p>
                  </div>
                  <div className="md:col-span-7">
                    <input
                      type="text"
                      name={key}
                      value={apiKeys[key] || ""}
                      onChange={handleChange}
                      disabled={isLocked}
                      placeholder="Not configured"
                      className={inputCls(isLocked)}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Settings;
