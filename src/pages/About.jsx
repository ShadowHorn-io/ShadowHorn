import React, { useContext } from "react";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";

const About = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-600";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-4xl w-full mx-auto space-y-6 pb-10">
          <div>
            <h1 className="text-xl font-semibold tracking-tight">About ShadowHorn</h1>
            <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
              Self-hosted OSINT, Attack-Surface Reconnaissance, and Cyber Threat Intelligence Workbench.
            </p>
          </div>

          <div className="app-surface rounded-lg p-5 space-y-3 text-[13px] leading-relaxed">
            <h2 className="text-[14px] font-semibold">Core Investigation Workflow</h2>
            <p className={mutedCls}>
              ShadowHorn unifies digital footprinting, infrastructure reconnaissance, threat intelligence enrichment,
              and visual link analysis into a single local workspace that runs out of the box with zero mandatory API keys.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
              {[
                {
                  title: "Recon Suite",
                  body: "126+ platform async username search, 7-probe keyless email intelligence (DNS, Gravatar, OpenPGP, breaches, stealers, GitHub), and full domain/attack-surface probing (multi-source subdomains, live HTTP tech fingerprinting, ASN/BGP, InternetDB ports & CVEs, TLS, and Wayback endpoints).",
                },
                {
                  title: "Investigation Graph & Cases",
                  body: "Interactive Cytoscape link graph supporting live 1-click pivoting across usernames, emails, domains, IPs, and CVEs. Save persistent Cases with node layouts, analyst notes, pivot trails, and print-ready HTML/PDF or Markdown reports.",
                },
                {
                  title: "Threat Intelligence",
                  body: "Single and bulk defanged log IOC extraction with CISA KEV active-exploitation status, FIRST EPSS scoring, Shodan InternetDB, NVD, and standard STIX 2.1 JSON / RFC-4180 CSV export.",
                },
                {
                  title: "Self-Hosted & Local First",
                  body: "Deployed via the standalone shadowhorn CLI and Docker Compose with local MongoDB persistence, JWT authentication, and optional connectors for VirusTotal, Shodan, AbuseIPDB, AlienVault OTX, GitHub, and OpenRouter.",
                },
              ].map((item) => (
                <div key={item.title} className={`p-3.5 rounded-md border ${borderCls}`}>
                  <div className="font-semibold text-[13px] mb-1">{item.title}</div>
                  <p className={`text-[12px] leading-relaxed ${mutedCls}`}>{item.body}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b text-[14px] font-semibold ${borderCls}`}>
              Architecture &amp; Stack
            </div>
            <div className={`divide-y text-[13px] ${isDark ? "divide-[#20222b]" : "divide-zinc-200"}`}>
              {[
                ["Frontend", "React 19, Vite, Tailwind CSS, Cytoscape.js, Chart.js"],
                ["Backend", "Python 3.13, Flask, Gunicorn, AsyncIO / aiohttp"],
                ["Database", "MongoDB 7 (local volume persistence)"],
                ["CLI & Packaging", "Zero-dependency Go CLI (shadowhorn), Multi-arch GHCR images"],
                ["Repository", "https://github.com/ShadowHorn-io/ShadowHorn"],
              ].map(([k, v]) => (
                <div key={k} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <span className={mutedCls}>{k}</span>
                  {v.startsWith("https://") ? (
                    <a href={v} target="_blank" rel="noopener noreferrer" className="font-mono text-[12px] text-blue-400 hover:underline">
                      {v}
                    </a>
                  ) : (
                    <span className="font-mono text-[12px]">{v}</span>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default About;
