"""
graph_builder.py

Builds a defensive attack-style directed graph for analysis.

Node types:
  - host:IP
  - svc:IP:PORT
  - vuln:IP:PORT:CVE
  - outcome:exposure:SEVERITY

Edges:
  host -> service -> vuln -> outcome
"""

import networkx as nx
from typing import Dict, Any, Optional, List


class DefensiveGraphBuilder:
    def __init__(self):
        self.G = nx.DiGraph()

    def add_host(self, ip: str, os_name: Optional[str] = None, status: str = "unknown"):
        """
        Add a host node.
        """
        node = f"host:{ip}"
        self.G.add_node(node, type="host", ip=ip, os=os_name, status=status)

    def add_service(
        self,
        ip: str,
        port: int,
        protocol: str,
        service: Optional[str] = None,
        product: Optional[str] = None,
        version: Optional[str] = None,
    ) -> str:
        """
        Add a service node attached to a host.
        """
        svc = f"svc:{ip}:{port}"
        self.G.add_node(
            svc,
            type="service",
            ip=ip,
            port=port,
            protocol=protocol,
            service=service,
            product=product,
            version=version,
        )
        self.G.add_edge(f"host:{ip}", svc)
        return svc

    def add_vulnerability(
        self,
        ip: str,
        port: int,
        cve: str,
        severity: Optional[str] = None,
        attack_techniques: Optional[List[str]] = None,
    ) -> str:
        """
        Add a vulnerability node and an 'outcome' node connected to it.
        """
        vuln = f"vuln:{ip}:{port}:{cve}"
        self.G.add_node(
            vuln,
            type="vuln",
            ip=ip,
            port=port,
            cve=cve,
            severity=severity,
            techniques=attack_techniques or [],
        )
        svc = f"svc:{ip}:{port}"
        self.G.add_edge(svc, vuln)

        outcome = f"outcome:exposure:{severity or 'unknown'}"
        self.G.add_node(outcome, type="outcome")
        self.G.add_edge(vuln, outcome)
        return vuln

    def enrich_severity(self, severity_lookup: Dict[str, str]):
        """
        Populate/override 'severity' for vuln nodes using a CVE -> severity mapping.

        Example severity_lookup:
          { "CVE-2021-1234": "critical", "CVE-2020-9999": "high" }
        """
        for n, data in self.G.nodes(data=True):
            if data.get("type") == "vuln":
                cve = data.get("cve")
                if cve and cve in severity_lookup:
                    data["severity"] = severity_lookup[cve]

    def build_from_scan(self, parsed_scan: Dict[str, Any]):
        """
        Build the graph from scanner.parse_nmap_xml() output.

        parsed_scan:
          { "hosts": { ip: { "status": str, "os": str, "services": [...] } } }
        """
        for ip, info in parsed_scan.get("hosts", {}).items():
            self.add_host(ip, os_name=info.get("os"), status=info.get("status"))
            for svc in info.get("services", []):
                self.add_service(
                    ip,
                    svc["port"],
                    svc["protocol"],
                    service=svc.get("service"),
                    product=svc.get("product"),
                    version=svc.get("version"),
                )
                for cve in svc.get("cves", []):
                    # Initial severity may be None; can be enriched later.
                    self.add_vulnerability(ip, svc["port"], cve)
        return self.G
