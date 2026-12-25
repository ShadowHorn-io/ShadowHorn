import React, { useState, useEffect, useRef, useContext, useMemo, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import CytoscapeComponent from "react-cytoscapejs";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { transformCorrelationToGraph } from "../utils/graphDataTransformer";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const TYPE_META = {
  root: { label: "Target", color: "#f4f4f5", lightColor: "#18181b" },
  username: { label: "Handle", color: "#3b82f6", lightColor: "#2563eb" },
  source: { label: "Account", color: "#0ea5e9", lightColor: "#0284c7" },
  email: { label: "Email", color: "#ec4899", lightColor: "#db2777" },
  domain: { label: "Domain", color: "#8b5cf6", lightColor: "#7c3aed" },
  ip: { label: "IP", color: "#6366f1", lightColor: "#4f46e5" },
  cve: { label: "CVE", color: "#ef4444", lightColor: "#dc2626" },
  threat_intel: { label: "Threat", color: "#f97316", lightColor: "#ea580c" },
  activity: { label: "Service", color: "#64748b", lightColor: "#475569" },
  location: { label: "Location", color: "#10b981", lightColor: "#059669" },
  connection: { label: "Org", color: "#14b8a6", lightColor: "#0d9488" },
  entity: { label: "Entity", color: "#f4f4f5", lightColor: "#18181b" },
};

function classifySeedInput(raw) {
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
      value: cleaned.toUpperCase(),
      transform: "cti_lookup",
      nodeType: "threat_intel",
      ioc_type: "cve",
      label: cleaned.toUpperCase(),
    };
  }
  if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(cleaned)) {
    return {
      value: cleaned,
      transform: "cti_lookup",
      nodeType: "threat_intel",
      ioc_type: "hash",
      label: cleaned.slice(0, 16) + "...",
    };
  }
  if (/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(cleaned)) {
    return {
      value: cleaned,
      transform: "domain_recon",
      nodeType: "threat_intel",
      ioc_type: "ip",
      label: cleaned,
    };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleaned)) {
    return {
      value: cleaned,
      transform: "email_intel",
      nodeType: "email",
      label: cleaned,
    };
  }
  if (
    /^https?:\/\//i.test(cleaned) ||
    /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(cleaned)
  ) {
    const dom = cleaned.replace(/^https?:\/\//i, "").split("/")[0];
    return {
      value: dom,
      transform: "domain_recon",
      nodeType: "threat_intel",
      ioc_type: "domain",
      label: dom,
    };
  }
  const handle = cleaned.replace(/^@/, "");
  return {
    value: handle,
    transform: "username_hunt",
    nodeType: "username",
    label: `@${handle}`,
  };
}

function getEffectiveType(nodeData) {
  if (!nodeData) return "activity";
  if (nodeData.isRoot || nodeData.type === "entity") return "root";
  if (nodeData.ioc_type === "cve") return "cve";
  if (nodeData.ioc_type === "ip") return "ip";
  if (nodeData.ioc_type === "domain") return "domain";
  if (nodeData.severity === "critical" || nodeData.severity === "high") return "cve";
  return TYPE_META[nodeData.type] ? nodeData.type : "activity";
}

function getNodePivotActions(node) {
  if (!node) return [];
  const actions = [];
  const rawVal = (node.fullIoc || node.label || "").trim();
  const cleanHandle = rawVal.replace(/^@/, "");
  const eff = getEffectiveType(node);

  if (eff === "email" || /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(rawVal)) {
    actions.push({
      id: "email_intel",
      label: "Run Email Intel",
      detail: "DNS, PGP, breaches, stealers",
      transform: "email_intel",
      value: rawVal,
    });
    const dom = rawVal.split("@")[1];
    if (dom) {
      actions.push({
        id: "domain_recon",
        label: `Scan ${dom}`,
        detail: "Subdomains, ports, TLS",
        transform: "domain_recon",
        value: dom,
      });
    }
  }

  if (
    eff === "domain" ||
    node.ioc_type === "domain" ||
    (/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(rawVal) && !rawVal.includes("@"))
  ) {
    actions.push({
      id: "domain_recon",
      label: "Scan Infrastructure",
      detail: "DNS, crt.sh, ports, CVEs, TLS",
      transform: "domain_recon",
      value: rawVal,
    });
    actions.push({
      id: "cti_lookup",
      label: "Enrich Threat Intel",
      detail: "Reputation & threat feeds",
      transform: "cti_lookup",
      value: rawVal,
    });
  }

  if (eff === "ip" || node.ioc_type === "ip") {
    actions.push({
      id: "cti_lookup",
      label: "Enrich IP Reputation",
      detail: "InternetDB, AbuseIPDB, VT",
      transform: "cti_lookup",
      value: rawVal,
    });
    actions.push({
      id: "domain_recon",
      label: "Scan Ports & RDAP",
      detail: "Open services, CPEs, CVEs",
      transform: "domain_recon",
      value: rawVal,
    });
  }

  if (eff === "cve" || /^CVE-\d{4}-\d{4,}$/i.test(rawVal) || node.ioc_type === "hash") {
    if (/^CVE-\d{4}-\d{4,}$/i.test(rawVal) || node.ioc_type === "hash") {
      actions.push({
        id: "cti_lookup",
        label: "Enrich NVD / KEV / EPSS",
        detail: "Exploitability & CISA KEV",
        transform: "cti_lookup",
        value: rawVal,
      });
    }
  }

  if (
    eff === "username" ||
    (eff === "root" && !rawVal.includes("@") && !rawVal.includes(".") && !/^CVE-/i.test(rawVal))
  ) {
    actions.push({
      id: "username_hunt",
      label: "Search 126+ Platforms",
      detail: "Find linked public accounts",
      transform: "username_hunt",
      value: cleanHandle,
    });
  }

  // Deduplicate by transform+value
  const seen = new Set();
  return actions.filter((a) => {
    const k = `${a.transform}:${a.value}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function getLayoutConfig(name) {
  if (name === "concentric") {
    return {
      name: "concentric",
      animate: true,
      animationDuration: 350,
      padding: 45,
      minNodeSpacing: 42,
      concentric: (node) => (node.data("isRoot") ? 10 : node.degree() || 1),
      levelWidth: () => 2,
    };
  }
  if (name === "breadthfirst") {
    return {
      name: "breadthfirst",
      directed: true,
      animate: true,
      animationDuration: 350,
      padding: 45,
      spacingFactor: 1.35,
    };
  }
  if (name === "grid") {
    return {
      name: "grid",
      animate: true,
      animationDuration: 300,
      padding: 40,
      avoidOverlap: true,
    };
  }
  return {
    name: "cose",
    animate: true,
    animationDuration: 450,
    padding: 50,
    nodeRepulsion: 6500,
    idealEdgeLength: 105,
    edgeElasticity: 90,
    gravity: 0.28,
    numIter: 600,
  };
}

const NodeVisualization = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const cyRef = useRef(null);
  const lastDeepLinkRef = useRef("");

  // Graph elements (nodes + edges)
  const [elements, setElements] = useState([]);
  const [layoutName, setLayoutName] = useState("cose");
  const [selectedNode, setSelectedNode] = useState(null);
  const [nodeSearch, setNodeSearch] = useState("");
  const [hiddenTypes, setHiddenTypes] = useState(new Set());

  // Seed & loader state
  const [seedInput, setSeedInput] = useState("");
  const [recentRecon, setRecentRecon] = useState([]);
  const [ctiInvestigations, setCtiInvestigations] = useState([]);
  const [correlations, setCorrelations] = useState([]);
  const [activeSourceLabel, setActiveSourceLabel] = useState("");

  // Execution state
  const [busyMessage, setBusyMessage] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [trail, setTrail] = useState([]);

  const pushTrail = useCallback((entry) => {
    setTrail((prev) => [{ ...entry, time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) }, ...prev].slice(0, 30));
  }, []);

  const runLayout = useCallback((name) => {
    setTimeout(() => {
      const cy = cyRef.current;
      if (!cy || cy.nodes().length === 0) return;
      try {
        cy.layout(getLayoutConfig(name)).run();
      } catch {
        // ignore
      }
    }, 40);
  }, []);

  // Load saved sources lists on mount
  useEffect(() => {
    authFetch("/api/osint/recent?limit=25")
      .then((r) => r.json())
      .then((d) => setRecentRecon(d.runs || []))
      .catch(() => {});

    authFetch("/api/investigations")
      .then((r) => r.json())
      .then((d) => setCtiInvestigations(d.investigations || []))
      .catch(() => {});

    authFetch("/api/list-identifiers")
      .then((r) => r.json())
      .then((d) => {
        const list = (d.identifiers || [])
          .map((item) => (typeof item === "string" ? { identifier: item, platforms: [] } : item))
          .filter((item) => item && item.identifier);
        setCorrelations(list);
      })
      .catch(() => {});
  }, []);

  // Merge new nodes/edges into graph deduplicated
  const mergeGraphElements = useCallback(
    (newNodes, newEdges, replace = false) => {
      setElements((prev) => {
        const base = replace ? [] : prev;
        const existingNodeIds = new Set(base.filter((e) => !e.data?.source).map((e) => e.data.id));
        const existingEdgeIds = new Set(base.filter((e) => e.data?.source).map((e) => e.data.id));

        const additions = [];
        for (const n of newNodes || []) {
          if (!existingNodeIds.has(n.id)) {
            existingNodeIds.add(n.id);
            additions.push({ data: { ...n, effType: getEffectiveType(n) } });
          }
        }
        for (const ed of newEdges || []) {
          if (!existingEdgeIds.has(ed.id)) {
            existingEdgeIds.add(ed.id);
            additions.push({ data: { ...ed } });
          }
        }
        return [...base, ...additions];
      });
      runLayout(layoutName);
    },
    [layoutName, runLayout]
  );

  // Execute live pivot on a node
  const executePivot = useCallback(
    async (transform, value, sourceNodeId) => {
      setBusyMessage(`Running ${transform.replace("_", " ")} on ${value}...`);
      setErrorMsg("");
      try {
        const res = await authFetch("/api/graph/pivot", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ transform, value, source_node_id: sourceNodeId }),
        });
        const data = await res.json();
        if (!res.ok) {
          setErrorMsg(data.error || "Pivot failed");
          return false;
        }
        mergeGraphElements(data.nodes || [], data.edges || [], false);
        pushTrail({ action: transform.replace("_", " "), target: value, summary: data.summary });
        return true;
      } catch {
        setErrorMsg("Unable to reach backend pivot engine");
        return false;
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail]
  );

  // Seed a brand new target directly onto the graph and run its first transform
  const seedTarget = useCallback(
    async (rawInput, replace = true) => {
      const spec = classifySeedInput(rawInput);
      if (!spec) return;
      const rootId = `root-${spec.transform}-${spec.value.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
      const rootNode = {
        id: rootId,
        label: spec.label,
        type: spec.nodeType,
        ioc_type: spec.ioc_type,
        fullIoc: spec.value,
        isRoot: true,
      };
      setSelectedNode({ ...rootNode, effType: getEffectiveType(rootNode) });
      setActiveSourceLabel(`Live: ${spec.label}`);
      mergeGraphElements([rootNode], [], replace);
      await executePivot(spec.transform, spec.value, rootId);
      // Refresh recent recon dropdown
      authFetch("/api/osint/recent?limit=25")
        .then((r) => r.json())
        .then((d) => setRecentRecon(d.runs || []))
        .catch(() => {});
    },
    [executePivot, mergeGraphElements]
  );

  // Load saved Recon run directly from MongoDB
  const loadSavedRecon = useCallback(
    async (kind, identifier) => {
      setBusyMessage(`Loading saved ${kind} graph for ${identifier}...`);
      setErrorMsg("");
      try {
        const res = await authFetch(`/api/graph/from-recon/${encodeURIComponent(kind)}/${encodeURIComponent(identifier)}`);
        const data = await res.json();
        if (!res.ok) {
          // Fallback: live seed if not yet persisted
          await seedTarget(identifier, true);
          return;
        }
        setActiveSourceLabel(`Recon (${kind}): ${data.target}`);
        setSelectedNode({ ...data.root, effType: getEffectiveType(data.root) });
        mergeGraphElements(data.nodes || [], data.edges || [], true);
        pushTrail({ action: `loaded ${kind}`, target: data.target, summary: data.summary });
      } catch {
        setErrorMsg("Failed to load saved recon graph");
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail, seedTarget]
  );

  // Load CTI Investigation
  const loadCtiInvestigation = useCallback(
    async (invId, invName) => {
      setBusyMessage(`Loading threat intel investigation...`);
      setErrorMsg("");
      try {
        const url = invId ? `/api/threat-intel/history?limit=40&investigation_id=${encodeURIComponent(invId)}` : "/api/threat-intel/history?limit=30";
        const res = await authFetch(url);
        const data = await res.json();
        const items = data.history || [];
        if (!items.length) {
          setErrorMsg("No indicators found in this investigation.");
          return;
        }
        const rootId = `cti-root-${invId || "all"}`;
        const nodes = [{ id: rootId, label: invName || "Threat Intel", type: "entity", isRoot: true }];
        const edges = [];
        items.forEach((item, idx) => {
          const nid = `ioc-${idx}-${item.ioc}`;
          nodes.push({
            id: nid,
            label: item.ioc.length > 34 ? item.ioc.slice(0, 34) + "..." : item.ioc,
            type: "threat_intel",
            ioc_type: item.ioc_type,
            fullIoc: item.ioc,
            severity: item.threat_score?.severity,
            threat_score: item.threat_score?.score,
          });
          edges.push({ id: `e-${rootId}-${nid}`, source: rootId, target: nid, relationship: item.ioc_type || "ioc" });
        });
        setActiveSourceLabel(`Threat Intel: ${invName || "Recent"}`);
        setSelectedNode(null);
        mergeGraphElements(nodes, edges, true);
        pushTrail({ action: "loaded CTI", target: invName || "All IOCs", summary: `${items.length} indicators` });
      } catch {
        setErrorMsg("Failed to load threat intel graph");
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail]
  );

  // Load Legacy Correlation
  const loadCorrelation = useCallback(
    async (identifier) => {
      setBusyMessage(`Loading correlation for ${identifier}...`);
      setErrorMsg("");
      try {
        const res = await authFetch(`/api/get-correlation/${encodeURIComponent(identifier)}`);
        const data = await res.json();
        if (!res.ok || data.error) {
          setErrorMsg(data.error || "Correlation not found");
          return;
        }
        const g = transformCorrelationToGraph(data);
        const nodes = (g.nodes || []).map((n) => ({ ...n, isRoot: n.type === "entity" }));
        const edges = (g.links || []).map((l, idx) => ({
          id: `corr-${idx}-${l.source}-${l.target}`,
          source: l.source,
          target: l.target,
          relationship: l.relationship || "linked",
        }));
        setActiveSourceLabel(`Correlation: ${identifier}`);
        setSelectedNode(null);
        mergeGraphElements(nodes, edges, true);
        pushTrail({ action: "loaded correlation", target: identifier, summary: `${nodes.length} nodes` });
      } catch {
        setErrorMsg("Failed to load correlation");
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail]
  );

  // Handle URL deep links: ?recon=username&target=torvalds | ?seed=scanme.nmap.org | ?ioc=CVE-...
  useEffect(() => {
    const reconKind = searchParams.get("recon");
    const target = searchParams.get("target");
    const seed = searchParams.get("seed") || searchParams.get("ioc");
    const key = `${reconKind || ""}::${target || ""}::${seed || ""}`;
    if (!key.replace(/:/g, "") || lastDeepLinkRef.current === key) return;
    lastDeepLinkRef.current = key;

    if (reconKind && target) {
      loadSavedRecon(reconKind, target);
    } else if (seed) {
      setSeedInput(seed);
      seedTarget(seed, true);
    }
  }, [searchParams, loadSavedRecon, seedTarget]);

  // Cytoscape style
  const stylesheet = useMemo(() => {
    const labelColor = isDark ? "#e4e4e7" : "#18181b";
    const edgeColor = isDark ? "#2e313d" : "#d4d4d8";
    const edgeTextColor = isDark ? "#71717a" : "#71717a";
    const nodeBg = isDark ? "#16181f" : "#ffffff";

    const typeRules = Object.entries(TYPE_META).map(([key, meta]) => ({
      selector: `node[effType = "${key}"]`,
      style: {
        "border-color": isDark ? meta.color : meta.lightColor,
      },
    }));

    return [
      {
        selector: "node",
        style: {
          "background-color": nodeBg,
          "border-width": 2,
          "border-color": isDark ? "#52525b" : "#a1a1aa",
          label: "data(label)",
          color: labelColor,
          "font-family": "Inter, system-ui, sans-serif",
          "font-size": "11px",
          "font-weight": 500,
          "text-valign": "bottom",
          "text-halign": "center",
          "text-margin-y": 6,
          "text-max-width": "110px",
          "text-wrap": "ellipsis",
          width: 30,
          height: 30,
        },
      },
      ...typeRules,
      {
        selector: "node[?isRoot]",
        style: {
          width: 42,
          height: 42,
          "border-width": 3,
          "font-size": "12px",
          "font-weight": 600,
        },
      },
      {
        selector: "edge",
        style: {
          width: 1.4,
          "line-color": edgeColor,
          "target-arrow-color": edgeColor,
          "target-arrow-shape": "triangle",
          "arrow-scale": 0.75,
          "curve-style": "bezier",
          label: "data(relationship)",
          "font-family": "JetBrains Mono, monospace",
          "font-size": "9px",
          color: edgeTextColor,
          "text-rotation": "autorotate",
          "text-margin-y": -6,
          "text-opacity": 0.75,
        },
      },
      {
        selector: "node:selected",
        style: {
          "border-width": 3.5,
          "background-color": isDark ? "#232634" : "#f4f4f5",
        },
      },
      {
        selector: ".dimmed",
        style: {
          opacity: 0.18,
        },
      },
      {
        selector: ".highlighted",
        style: {
          opacity: 1,
          "line-color": "#3b82f6",
          "target-arrow-color": "#3b82f6",
          width: 2,
        },
      },
    ];
  }, [isDark]);

  // Apply search / type visibility filters on Cytoscape instance
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.nodes().forEach((n) => {
        const eff = n.data("effType");
        const hidden = hiddenTypes.has(eff);
        n.style("display", hidden ? "none" : "element");
      });
      cy.elements().removeClass("dimmed highlighted");
      if (nodeSearch.trim()) {
        const needle = nodeSearch.trim().toLowerCase();
        const matches = cy.nodes().filter((n) => {
          const hay = `${n.data("label") || ""} ${n.data("fullIoc") || ""} ${n.data("url") || ""}`.toLowerCase();
          return hay.includes(needle);
        });
        if (matches.length > 0) {
          cy.elements().addClass("dimmed");
          matches.removeClass("dimmed").addClass("highlighted");
          matches.connectedEdges().removeClass("dimmed").addClass("highlighted");
        }
      }
    });
  }, [hiddenTypes, nodeSearch, elements]);

  const handleCyInit = useCallback((cy) => {
    if (cyRef.current === cy) return;
    cyRef.current = cy;

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      setSelectedNode(node.data());
      cy.elements().removeClass("dimmed highlighted");
      const hood = node.closedNeighborhood();
      cy.elements().not(hood).addClass("dimmed");
      hood.addClass("highlighted");
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        setSelectedNode(null);
        cy.elements().removeClass("dimmed highlighted");
      }
    });
  }, []);

  const nodeCount = useMemo(() => elements.filter((e) => !e.data?.source).length, [elements]);
  const edgeCount = useMemo(() => elements.filter((e) => !!e.data?.source).length, [elements]);

  const presentTypes = useMemo(() => {
    const counts = {};
    elements.forEach((e) => {
      if (!e.data?.source) {
        const t = e.data.effType || "activity";
        counts[t] = (counts[t] || 0) + 1;
      }
    });
    return counts;
  }, [elements]);

  const selectedNeighbors = useMemo(() => {
    if (!selectedNode) return [];
    const nodeMap = new Map(elements.filter((e) => !e.data?.source).map((e) => [e.data.id, e.data]));
    const out = [];
    elements.forEach((e) => {
      if (!e.data?.source) return;
      if (e.data.source === selectedNode.id && nodeMap.has(e.data.target)) {
        out.push({ rel: e.data.relationship, node: nodeMap.get(e.data.target) });
      } else if (e.data.target === selectedNode.id && nodeMap.has(e.data.source)) {
        out.push({ rel: e.data.relationship, node: nodeMap.get(e.data.source) });
      }
    });
    return out;
  }, [elements, selectedNode]);

  const exportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const png = cy.png({ bg: isDark ? "#0b0c10" : "#ffffff", full: true, scale: 2 });
    const a = document.createElement("a");
    a.href = png;
    a.download = `shadowhorn_graph_${Date.now()}.png`;
    a.click();
  };

  const exportMarkdownDossier = () => {
    const nodes = elements.filter((e) => !e.data?.source).map((e) => e.data);
    const edges = elements.filter((e) => !!e.data?.source).map((e) => e.data);
    const byType = {};
    nodes.forEach((n) => {
      const k = TYPE_META[n.effType]?.label || n.effType || "Entity";
      if (!byType[k]) byType[k] = [];
      byType[k].push(n);
    });

    const lines = [
      `# ShadowHorn Investigation Dossier`,
      ``,
      `- **Scope:** ${activeSourceLabel || "Interactive Graph"}`,
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Entities:** ${nodes.length} nodes, ${edges.length} relationships`,
      ``,
    ];

    if (trail.length > 0) {
      lines.push(`## Investigation Trail`, ``);
      [...trail].reverse().forEach((t) => {
        lines.push(`- \`${t.time}\` — **${t.action}** on \`${t.target}\`: ${t.summary}`);
      });
      lines.push(``);
    }

    lines.push(`## Discovered Entities`, ``);
    Object.entries(byType).forEach(([group, list]) => {
      lines.push(`### ${group} (${list.length})`, ``);
      list.forEach((n) => {
        const extra = [n.url, n.description, n.severity ? `severity: ${n.severity}` : ""].filter(Boolean).join(" — ");
        lines.push(`- \`${n.fullIoc || n.label}\`${extra ? ` — ${extra}` : ""}`);
      });
      lines.push(``);
    });

    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowhorn_dossier_${Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportJson = () => {
    const payload = {
      scope: activeSourceLabel,
      exported_at: new Date().toISOString(),
      trail,
      nodes: elements.filter((e) => !e.data?.source).map((e) => e.data),
      edges: elements.filter((e) => !!e.data?.source).map((e) => e.data),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowhorn_graph_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = isDark
    ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
    : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500";
  const primaryBtnCls = isDark
    ? "bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-40"
    : "bg-zinc-900 text-white hover:bg-zinc-800 disabled:opacity-40";
  const secondaryBtnCls = isDark
    ? "bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27]"
    : "bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50";

  const pivotActions = useMemo(() => getNodePivotActions(selectedNode), [selectedNode]);

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-hidden min-h-0">
        <Topbar />

        {/* Unified Investigation Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 mb-3 shrink-0">
          {/* Live Seed Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (seedInput.trim()) seedTarget(seedInput.trim(), elements.length === 0);
            }}
            className="flex items-center gap-2 flex-1 min-w-[260px] max-w-lg"
          >
            <input
              type="text"
              value={seedInput}
              onChange={(e) => setSeedInput(e.target.value)}
              placeholder="Seed target: @handle, email, domain, IP, or CVE..."
              className={`flex-1 h-8 px-3 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
            />
            <button
              type="submit"
              disabled={!seedInput.trim() || !!busyMessage}
              className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer transition shrink-0 ${primaryBtnCls}`}
            >
              {elements.length > 0 ? "Add & Pivot" : "Investigate"}
            </button>
          </form>

          {/* Load Saved Source Dropdown + Canvas Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <select
              value=""
              onChange={(e) => {
                const val = e.target.value;
                if (!val) return;
                const [srcType, a, b] = val.split("::");
                if (srcType === "recon") loadSavedRecon(a, b);
                else if (srcType === "cti") loadCtiInvestigation(a, b);
                else if (srcType === "corr") loadCorrelation(a);
              }}
              className={`h-8 px-2.5 rounded-md border text-[12px] max-w-[220px] focus:outline-none cursor-pointer ${inputCls}`}
            >
              <option value="">Load saved investigation...</option>
              {recentRecon.length > 0 && (
                <optgroup label="Saved Recon Runs">
                  {recentRecon.map((r) => (
                    <option key={`recon-${r.kind}-${r.identifier}`} value={`recon::${r.kind}::${r.identifier}`}>
                      [{r.kind}] {r.target} ({r.summary})
                    </option>
                  ))}
                </optgroup>
              )}
              {ctiInvestigations.length > 0 && (
                <optgroup label="Threat Intel Investigations">
                  {ctiInvestigations.map((inv) => (
                    <option key={`cti-${inv.id}`} value={`cti::${inv.id}::${inv.name}`}>
                      [CTI] {inv.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {correlations.length > 0 && (
                <optgroup label="Correlations">
                  {correlations.map((item) => {
                    const ident = typeof item === "string" ? item : item.identifier;
                    const plats = Array.isArray(item?.platforms) && item.platforms.length ? ` (${item.platforms.length} sources)` : "";
                    return (
                      <option key={`corr-${ident}`} value={`corr::${ident}::`}>
                        [Correlation] {ident}{plats}
                      </option>
                    );
                  })}
                </optgroup>
              )}
            </select>

            <select
              value={layoutName}
              onChange={(e) => {
                setLayoutName(e.target.value);
                runLayout(e.target.value);
              }}
              className={`h-8 px-2 rounded-md border text-[12px] focus:outline-none cursor-pointer ${inputCls}`}
            >
              <option value="cose">Layout: Force</option>
              <option value="concentric">Layout: Radial</option>
              <option value="breadthfirst">Layout: Hierarchy</option>
              <option value="grid">Layout: Grid</option>
            </select>

            <button
              onClick={() => cyRef.current?.fit(undefined, 40)}
              disabled={nodeCount === 0}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
            >
              Fit
            </button>

            <button
              onClick={exportMarkdownDossier}
              disabled={nodeCount === 0}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
              title="Export complete Markdown intelligence dossier"
            >
              Dossier (.md)
            </button>

            <button
              onClick={exportPng}
              disabled={nodeCount === 0}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
            >
              PNG
            </button>

            <button
              onClick={exportJson}
              disabled={nodeCount === 0}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
            >
              JSON
            </button>

            {nodeCount > 0 && (
              <button
                onClick={() => {
                  setElements([]);
                  setSelectedNode(null);
                  setTrail([]);
                  setActiveSourceLabel("");
                  setErrorMsg("");
                }}
                className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Status / Progress strip */}
        {busyMessage && (
          <div className="app-surface rounded-md overflow-hidden mb-3 shrink-0">
            <div className="h-[2px] progress-indeterminate" />
            <div className="px-3 py-1.5 text-[12px] flex items-center justify-between">
              <span>{busyMessage}</span>
              <span className={`font-mono text-[11px] ${mutedCls}`}>Live transform</span>
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="mb-3 px-3.5 py-2 rounded-md border border-red-500/30 bg-red-500/10 text-red-400 text-[12px] flex items-center justify-between shrink-0">
            <span>{errorMsg}</span>
            <button onClick={() => setErrorMsg("")} className="cursor-pointer ml-3 hover:underline">
              Dismiss
            </button>
          </div>
        )}

        {/* Main Workspace Split: Canvas + Right Inspector */}
        <div className="flex-1 flex gap-4 min-h-0 overflow-hidden">
          {/* Graph Canvas Container */}
          <div
            className={`flex-1 relative rounded-lg border overflow-hidden min-w-0 ${borderCls} ${
              isDark ? "bg-[#0b0c10]" : "bg-[#f8f8fa]"
            }`}
          >
            {/* Top-left floating filter & counters */}
            {nodeCount > 0 && (
              <div className="absolute top-3 left-3 right-3 z-10 flex flex-wrap items-center justify-between gap-2 pointer-events-none">
                <div className="flex items-center gap-2 pointer-events-auto">
                  <input
                    type="text"
                    value={nodeSearch}
                    onChange={(e) => setNodeSearch(e.target.value)}
                    placeholder="Find node..."
                    className={`h-7 px-2.5 rounded-md border text-[12px] w-40 focus:outline-none ${inputCls}`}
                  />
                  <span
                    className={`px-2 py-1 rounded-md border text-[11px] font-mono tabular-nums ${
                      isDark ? "bg-[#111217]/95 border-[#20222b] text-zinc-400" : "bg-white/95 border-zinc-200 text-zinc-600"
                    }`}
                  >
                    {nodeCount} nodes · {edgeCount} links
                  </span>
                </div>

                {/* Clickable Legend Filters */}
                <div className="flex flex-wrap gap-1 pointer-events-auto">
                  {Object.entries(presentTypes).map(([t, count]) => {
                    const meta = TYPE_META[t] || TYPE_META.activity;
                    const hidden = hiddenTypes.has(t);
                    return (
                      <button
                        key={t}
                        onClick={() =>
                          setHiddenTypes((prev) => {
                            const next = new Set(prev);
                            if (next.has(t)) next.delete(t);
                            else next.add(t);
                            return next;
                          })
                        }
                        className={`flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] cursor-pointer transition ${
                          hidden
                            ? "opacity-40 line-through"
                            : ""
                        } ${isDark ? "bg-[#111217]/95 border-[#20222b] text-zinc-300" : "bg-white/95 border-zinc-200 text-zinc-700"}`}
                      >
                        <span
                          className="w-2 h-2 rounded-full"
                          style={{ backgroundColor: isDark ? meta.color : meta.lightColor }}
                        />
                        <span>{meta.label}</span>
                        <span className="font-mono text-[10px] opacity-60">{count}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Empty Onboarding State */}
            {nodeCount === 0 && !busyMessage ? (
              <div className="absolute inset-0 flex items-center justify-center p-6">
                <div className="max-w-lg w-full text-center space-y-5">
                  <div className="space-y-1.5">
                    <h2 className="text-base font-semibold">Interactive Investigation Graph</h2>
                    <p className={`text-[13px] leading-relaxed ${mutedCls}`}>
                      Start with a single username, email, domain, IP, or CVE. Click any discovered node to pivot live across platforms, breaches, subdomains, ports, and vulnerabilities.
                    </p>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-left">
                    {[
                      { label: "@torvalds", desc: "Username → 126+ sites & emails", val: "torvalds" },
                      { label: "scanme.nmap.org", desc: "Domain → IPs, ports, CVEs, TLS", val: "scanme.nmap.org" },
                      { label: "torvalds@linux-foundation.org", desc: "Email → DNS, PGP, breaches", val: "torvalds@linux-foundation.org" },
                      { label: "CVE-2021-44228", desc: "CVE → CISA KEV & FIRST EPSS", val: "CVE-2021-44228" },
                    ].map((sample) => (
                      <button
                        key={sample.val}
                        onClick={() => {
                          setSeedInput(sample.val);
                          seedTarget(sample.val, true);
                        }}
                        className={`p-3 rounded-lg border text-left transition cursor-pointer ${
                          isDark
                            ? "bg-[#111217] border-[#20222b] hover:border-[#2e313d]"
                            : "bg-white border-zinc-200 hover:border-zinc-300"
                        }`}
                      >
                        <div className="font-mono text-[12px] font-medium truncate">{sample.label}</div>
                        <div className={`text-[11px] mt-0.5 ${mutedCls}`}>{sample.desc}</div>
                      </button>
                    ))}
                  </div>

                  {recentRecon.length > 0 && (
                    <div className={`pt-4 border-t text-left ${borderCls}`}>
                      <div className={`text-[11px] font-medium mb-2 ${mutedCls}`}>Or open a saved Recon run:</div>
                      <div className="flex flex-wrap gap-1.5">
                        {recentRecon.slice(0, 6).map((r) => (
                          <button
                            key={`${r.kind}-${r.identifier}`}
                            onClick={() => loadSavedRecon(r.kind, r.identifier)}
                            className={`px-2.5 py-1 rounded-md border text-[11px] font-mono cursor-pointer ${secondaryBtnCls}`}
                          >
                            {r.target}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <CytoscapeComponent
                elements={elements}
                stylesheet={stylesheet}
                style={{ width: "100%", height: "100%" }}
                cy={handleCyInit}
                wheelSensitivity={0.25}
              />
            )}
          </div>

          {/* Right Inspector & Live Pivot Drawer */}
          <aside className="w-[330px] shrink-0 app-surface rounded-lg flex flex-col overflow-hidden">
            {selectedNode ? (
              <>
                <div className={`px-4 py-3 border-b flex items-start justify-between gap-2 ${borderCls}`}>
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 mb-1">
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{
                          backgroundColor:
                            (isDark
                              ? TYPE_META[selectedNode.effType]?.color
                              : TYPE_META[selectedNode.effType]?.lightColor) || "#71717a",
                        }}
                      />
                      <span className={`text-[11px] font-medium ${mutedCls}`}>
                        {TYPE_META[selectedNode.effType]?.label || "Entity"}
                      </span>
                    </div>
                    <h3 className="font-mono text-[13px] font-semibold break-all">
                      {selectedNode.fullIoc || selectedNode.label}
                    </h3>
                  </div>
                  <button
                    onClick={() => {
                      setSelectedNode(null);
                      cyRef.current?.elements().removeClass("dimmed highlighted");
                    }}
                    className={`p-1 rounded cursor-pointer ${mutedCls} hover:text-zinc-200`}
                    title="Close inspector"
                  >
                    ✕
                  </button>
                </div>

                <div className="flex-1 overflow-y-auto p-4 space-y-5 text-[12px]">
                  {/* 1-Click Live Pivots */}
                  {pivotActions.length > 0 && (
                    <div className="space-y-2">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Live Graph Pivots</div>
                      <div className="space-y-1.5">
                        {pivotActions.map((act) => (
                          <button
                            key={act.id}
                            disabled={!!busyMessage}
                            onClick={() => executePivot(act.transform, act.value, selectedNode.id)}
                            className={`w-full px-3 py-2 rounded-md border text-left transition cursor-pointer disabled:opacity-40 flex items-center justify-between gap-2 ${
                              isDark
                                ? "bg-[#16181f] border-[#262934] hover:border-zinc-500 text-zinc-100"
                                : "bg-zinc-50 border-zinc-200 hover:border-zinc-400 text-zinc-900"
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="font-medium text-[12px]">{act.label}</div>
                              <div className={`text-[11px] ${mutedCls}`}>{act.detail}</div>
                            </div>
                            <span className={mutedCls}>&rarr;</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Quick Links */}
                  <div className="flex flex-wrap gap-1.5">
                    {selectedNode.url && (
                      <a
                        href={selectedNode.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={`px-2.5 py-1 rounded-md border text-[11px] font-medium ${secondaryBtnCls}`}
                      >
                        Open URL &nearr;
                      </a>
                    )}
                    {(selectedNode.ioc_type === "cve" || selectedNode.ioc_type === "ip" || selectedNode.ioc_type === "hash") && (
                      <button
                        onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(selectedNode.fullIoc || selectedNode.label)}`)}
                        className={`px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                      >
                        Open in Threat Intel &rarr;
                      </button>
                    )}
                    <button
                      onClick={() => navigator.clipboard?.writeText(selectedNode.fullIoc || selectedNode.label || "")}
                      className={`px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                    >
                      Copy Value
                    </button>
                  </div>

                  {/* Node Metadata */}
                  <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                    <div className={`text-[11px] font-medium ${mutedCls}`}>Properties</div>
                    {selectedNode.platform && (
                      <div className="flex justify-between gap-2">
                        <span className={mutedCls}>Platform</span>
                        <span className="font-mono">{selectedNode.platform}</span>
                      </div>
                    )}
                    {selectedNode.severity && (
                      <div className="flex justify-between gap-2">
                        <span className={mutedCls}>Severity</span>
                        <span className="font-mono uppercase text-red-400">{selectedNode.severity}</span>
                      </div>
                    )}
                    {selectedNode.threat_score != null && (
                      <div className="flex justify-between gap-2">
                        <span className={mutedCls}>Threat Score</span>
                        <span className="font-mono">{selectedNode.threat_score}/100</span>
                      </div>
                    )}
                    {selectedNode.location && (
                      <div className="flex justify-between gap-2">
                        <span className={mutedCls}>Location</span>
                        <span>{selectedNode.location}</span>
                      </div>
                    )}
                    {selectedNode.description && (
                      <div>
                        <div className={`${mutedCls} mb-0.5`}>Details</div>
                        <p className="leading-relaxed">{selectedNode.description}</p>
                      </div>
                    )}
                    {selectedNode.bio && (
                      <div>
                        <div className={`${mutedCls} mb-0.5`}>Bio</div>
                        <p className="leading-relaxed">{selectedNode.bio}</p>
                      </div>
                    )}
                  </div>

                  {/* Connected Neighbors */}
                  {selectedNeighbors.length > 0 && (
                    <div className={`pt-3 border-t space-y-1.5 ${borderCls}`}>
                      <div className={`text-[11px] font-medium ${mutedCls}`}>
                        Connected Entities ({selectedNeighbors.length})
                      </div>
                      <div className="space-y-1 max-h-48 overflow-y-auto">
                        {selectedNeighbors.slice(0, 25).map(({ rel, node }, idx) => (
                          <button
                            key={`${node.id}-${idx}`}
                            onClick={() => {
                              setSelectedNode(node);
                              const cy = cyRef.current;
                              if (cy) {
                                const el = cy.getElementById(node.id);
                                if (el && el.length) {
                                  cy.animate({ center: { eles: el }, duration: 250 });
                                  cy.elements().removeClass("dimmed highlighted");
                                  const hood = el.closedNeighborhood();
                                  cy.elements().not(hood).addClass("dimmed");
                                  hood.addClass("highlighted");
                                }
                              }
                            }}
                            className={`w-full px-2 py-1.5 rounded text-left flex items-center justify-between gap-2 cursor-pointer transition ${
                              isDark ? "hover:bg-white/[0.04]" : "hover:bg-zinc-100"
                            }`}
                          >
                            <span className="font-mono text-[11px] truncate">{node.label}</span>
                            <span className={`text-[10px] shrink-0 ${mutedCls}`}>{rel}</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </>
            ) : (
              <>
                <div className={`px-4 py-3 border-b ${borderCls}`}>
                  <h3 className="text-[13px] font-semibold">Investigation Inspector</h3>
                  <p className={`text-[11px] mt-0.5 ${mutedCls}`}>
                    {activeSourceLabel || "Select any node to inspect or pivot live."}
                  </p>
                </div>

                <div className="flex-1 overflow-y-auto p-4 space-y-4 text-[12px]">
                  <div className={`space-y-1.5 ${mutedCls}`}>
                    <div className="font-medium text-zinc-300 text-[12px]">How live pivoting works</div>
                    <p className="leading-relaxed">
                      1. Drop any username, email, domain, IP, or CVE in the bar above.
                    </p>
                    <p className="leading-relaxed">
                      2. Click any discovered node on the canvas to expand it into connected infrastructure, accounts, breaches, or CVEs.
                    </p>
                    <p className="leading-relaxed">
                      3. Export the full visual graph as PNG or a structured Markdown intelligence dossier.
                    </p>
                  </div>

                  {trail.length > 0 && (
                    <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Session Trail</div>
                      <div className="space-y-2">
                        {trail.map((item, idx) => (
                          <div key={idx} className={`p-2 rounded-md border ${borderCls} ${isDark ? "bg-[#0d0e12]" : "bg-zinc-50"}`}>
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[11px] font-medium truncate">{item.target}</span>
                              <span className={`font-mono text-[10px] shrink-0 ${mutedCls}`}>{item.time}</span>
                            </div>
                            <div className={`text-[11px] mt-0.5 ${mutedCls}`}>
                              {item.action} &middot; {item.summary}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </>
            )}
          </aside>
        </div>
      </div>
    </div>
  );
};

export default NodeVisualization;
