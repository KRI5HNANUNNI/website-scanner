"""
Module 1: Asset Topology Graph Builder
Converts scan results into a hierarchical JSON for D3/Vis.js force-directed graph.
"""

import json

# Risk color mapping
RISK_COLORS = {
    "critical": "#ff2d55",   # Red
    "high":     "#ff6b35",   # Orange-Red
    "medium":   "#ffd60a",   # Yellow
    "low":      "#30d158",   # Green
    "info":     "#0a84ff",   # Blue
    "secure":   "#30d158",   # Green
    "unknown":  "#636366",   # Grey
}

DANGEROUS_PORTS = {21, 23, 3306, 5432, 1433, 6379, 27017, 9200, 11211}
WARN_PORTS = {8080, 8443, 8888, 9090, 4444, 5000}


def _port_risk(port_num):
    try:
        p = int(port_num)
    except (ValueError, TypeError):
        return "info"
    if p in DANGEROUS_PORTS:
        return "critical"
    if p in WARN_PORTS:
        return "medium"
    return "low"


def _cve_risk(cve_entry):
    """Infer risk from CVE severity text."""
    if not cve_entry:
        return "info"
    text = str(cve_entry).lower()
    if any(k in text for k in ["critical", "rce", "remote code"]):
        return "critical"
    if any(k in text for k in ["high", "sqli", "injection"]):
        return "high"
    if "medium" in text:
        return "medium"
    return "low"


def build_topology_json(scan_result: dict, scan_id: int) -> dict:
    """
    Build a graph JSON with nodes and edges from a scan result dict.
    Returns: { nodes: [...], edges: [...] }
    """
    nodes = []
    edges = []
    node_id_counter = [0]

    def next_id():
        node_id_counter[0] += 1
        return node_id_counter[0]

    # ── Root: Target Domain ──
    root_id = next_id()
    url = scan_result.get("url") or "Unknown Target"
    ip = scan_result.get("ip") or ""
    risk = (scan_result.get("risk") or "LOW").lower()
    risk_color = RISK_COLORS.get(risk, RISK_COLORS["unknown"])

    nodes.append({
        "id": root_id,
        "label": url,
        "title": f"Target: {url}\nIP: {ip}\nRisk: {risk.upper()}",
        "group": "root",
        "color": risk_color,
        "size": 30,
        "font": {"size": 14, "bold": True},
        "shape": "dot",
        "level": 0,
    })

    # ── Subdomains ──
    subdomains = scan_result.get("subdomains") or []
    if isinstance(subdomains, list):
        for sub in subdomains[:30]:  # Cap for performance
            sub_id = next_id()
            sub_label = str(sub) if sub else "subdomain"
            nodes.append({
                "id": sub_id,
                "label": sub_label,
                "title": f"Subdomain: {sub_label}",
                "group": "subdomain",
                "color": RISK_COLORS["info"],
                "size": 18,
                "shape": "diamond",
                "level": 1,
            })
            edges.append({"from": root_id, "to": sub_id, "label": "subdomain"})

    # ── Infrastructure (Server/Tech/CMS) ──
    infra_list = []
    if scan_result.get("server") and scan_result["server"] != "Unknown":
        infra_list.append(("Server", scan_result["server"]))
    if scan_result.get("technology") and scan_result["technology"] != "Unknown":
        infra_list.append(("Technology", scan_result["technology"]))
    if scan_result.get("cms_info") and scan_result["cms_info"] != "Unknown":
        infra_list.append(("CMS", scan_result["cms_info"]))
        
    tech_node_map = {}
    for infra_type, infra_val in infra_list:
        infra_id = next_id()
        tech_node_map[infra_val] = infra_id
        nodes.append({
            "id": infra_id,
            "label": str(infra_val)[:20],
            "title": f"Infrastructure: {infra_type}\nName: {infra_val}",
            "group": "infra",
            "color": RISK_COLORS["info"],
            "size": 18,
            "shape": "hexagon",
            "level": 1,
        })
        edges.append({"from": root_id, "to": infra_id, "label": infra_type[:10]})

    # ── Open Ports ──
    ports = scan_result.get("ports") or []
    if isinstance(ports, list):
        for port_entry in ports[:20]:
            port_id = next_id()
            # port_entry might be int or dict
            if isinstance(port_entry, dict):
                port_num = port_entry.get("port", port_entry.get("number", "?"))
                service = port_entry.get("service", port_entry.get("name", "unknown"))
            else:
                port_num = str(port_entry)
                service = "unknown"

            p_risk = _port_risk(port_num)
            nodes.append({
                "id": port_id,
                "label": f":{port_num}",
                "title": f"Port {port_num} — {service}\nRisk: {p_risk.upper()}",
                "group": "port",
                "color": RISK_COLORS[p_risk],
                "size": 14,
                "shape": "box",
                "level": 2,
            })
            edges.append({"from": root_id, "to": port_id, "label": service[:10]})

    # ── CVEs ──
    cve_data = scan_result.get("cve_data") or {}
    cves_to_process = []
    if isinstance(cve_data, dict):
        for tech, cve_list in cve_data.items():
            if tech == "Note": continue
            if isinstance(cve_list, list):
                for c in cve_list: cves_to_process.append((tech, c))
            elif not isinstance(cve_list, dict):
                cves_to_process.append((tech, cve_list))
    elif isinstance(cve_data, list):
        for c in cve_data: cves_to_process.append((None, c))
        
    for tech, cve in cves_to_process[:40]:
        cve_id = next_id()
        cve_label = str(cve.get("id", "CVE")) if isinstance(cve, dict) else str(cve)[:20]
        cve_desc = str(cve.get("description", "")) if isinstance(cve, dict) else str(cve)
        c_risk = _cve_risk(cve_desc)
        nodes.append({
            "id": cve_id,
            "label": cve_label,
            "title": f"CVE: {cve_label}\n{cve_desc[:120]}",
            "group": "cve",
            "color": RISK_COLORS[c_risk],
            "size": 16,
            "shape": "triangle",
            "level": 3,
        })
        parent_id = tech_node_map.get(tech, root_id) if tech else root_id
        edges.append({"from": parent_id, "to": cve_id, "label": "vuln", "color": {"color": RISK_COLORS[c_risk]}})

    # ── Fuzzed Paths ──
    fuzzed = scan_result.get("fuzzed_files") or []
    if isinstance(fuzzed, list):
        for path in fuzzed[:30]:
            fz_id = next_id()
            path_str = str(path) if path else "/?"
            path_lower = path_str.lower() if path_str else ""
            is_admin = "admin" in path_lower or "panel" in path_lower
            fz_risk = "high" if is_admin else "info"
            nodes.append({
                "id": fz_id,
                "label": path_str[:25],
                "title": f"Discovered Path: {path_str}",
                "group": "path",
                "color": RISK_COLORS[fz_risk],
                "size": 12,
                "shape": "ellipse",
                "level": 2,
            })
            edges.append({"from": root_id, "to": fz_id, "label": "dir"})

    # ── Vulnerabilities from scanner ──
    vulns = scan_result.get("vulnerability_results") or []
    if isinstance(vulns, list):
        for vuln in vulns[:30]:
            v_id = next_id()
            if isinstance(vuln, dict):
                v_label = vuln.get("vulnerability_type", vuln.get("type", vuln.get("name", "Vulnerability")))[:20]
                v_sev = vuln.get("severity", vuln.get("risk", "medium")).lower()
            else:
                v_label = str(vuln)[:20]
                v_sev = "medium"
            v_color = RISK_COLORS.get(v_sev, RISK_COLORS["medium"])
            nodes.append({
                "id": v_id,
                "label": v_label,
                "title": f"Vulnerability: {v_label}\nSeverity: {v_sev.upper()}",
                "group": "vuln",
                "color": v_color,
                "size": 15,
                "shape": "star",
                "level": 3,
            })
            edges.append({"from": root_id, "to": v_id, "label": "vuln", "color": {"color": v_color}})

    return {
        "scan_id": scan_id,
        "target": url,
        "nodes": nodes,
        "edges": edges,
        "legend": [
            {"label": "Target Domain", "color": risk_color, "shape": "dot"},
            {"label": "Subdomain", "color": RISK_COLORS["info"], "shape": "diamond"},
            {"label": "Infrastructure", "color": RISK_COLORS["info"], "shape": "hexagon"},
            {"label": "Open Port", "color": RISK_COLORS["low"], "shape": "box"},
            {"label": "CVE", "color": RISK_COLORS["critical"], "shape": "triangle"},
            {"label": "Dir Path", "color": RISK_COLORS["medium"], "shape": "ellipse"},
            {"label": "Vulnerability", "color": RISK_COLORS["high"], "shape": "star"},
        ]
    }
