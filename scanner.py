"""
scanner.py

Safe Nmap XML parser (no active scanning, just reads files).

Returns a structure like:
{
  "hosts": {
    "192.168.1.10": {
      "status": "up",
      "os": "Linux 3.x",
      "hostname": "web01.local",
      "services": [
        {
          "port": 22,
          "protocol": "tcp",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "8.2p1",
          "cves": ["CVE-2020-1234", ...]
        },
        ...
      ],
    },
    ...
  }
}
"""

from lxml import etree
from typing import Dict, Any, List, Optional
import re

CVE_REGEX = re.compile(r"(CVE-\d{4}-\d{4,7})", flags=re.IGNORECASE)


def _extract_cves_from_scripts(port_elem) -> List[str]:
    cves: List[str] = []
    for script in port_elem.findall("script"):
        out = script.get("output", "") or ""
        found = CVE_REGEX.findall(out)
        cves.extend([c.upper() for c in found])
    return sorted(set(cves))


def _best_os_match(host_elem) -> Optional[str]:
    # handle multiple osmatch entries, pick highest accuracy if present
    osmatches = host_elem.findall("os/osmatch")
    if not osmatches:
        return None
    best = max(osmatches, key=lambda e: int(e.get("accuracy", "0")))
    return best.get("name")


def _hostname(host_elem) -> Optional[str]:
    hn = host_elem.find("hostnames/hostname")
    if hn is None:
        return None
    return hn.get("name")


def parse_nmap_xml(xml_path: str) -> Dict[str, Any]:
    """
    Safe parser: no active scanning, only reading XML.

    Args:
        xml_path: Path to an Nmap -oX XML file.

    Returns:
        Dict with "hosts" mapping IP -> host info.
    """
    try:
        tree = etree.parse(xml_path)
    except Exception as e:
        raise ValueError(f"Failed to parse XML '{xml_path}': {e}")

    root = tree.getroot()
    hosts: Dict[str, Any] = {}

    for host in root.findall("host"):
        addr = host.find("address")
        if addr is None:
            continue
        ip = addr.get("addr")
        if not ip:
            continue

        status_tag = host.find("status")
        status = status_tag.get("state") if status_tag is not None else "unknown"

        host_info: Dict[str, Any] = {
            "status": status,
            "services": [],
            "os": _best_os_match(host),
            "hostname": _hostname(host),
        }

        # ports
        for p in host.findall("ports/port"):
            try:
                portnum = int(p.get("portid"))
            except (TypeError, ValueError):
                continue

            proto = p.get("protocol") or "tcp"
            svc_elem = p.find("service")
            service_name = svc_elem.get("name") if svc_elem is not None else None
            product = svc_elem.get("product") if svc_elem is not None else None
            version = svc_elem.get("version") if svc_elem is not None else None

            cves = _extract_cves_from_scripts(p)

            service = {
                "port": portnum,
                "protocol": proto,
                "service": service_name,
                "product": product,
                "version": version,
                "cves": cves,
            }
            host_info["services"].append(service)

        hosts[ip] = host_info

    return {"hosts": hosts}
