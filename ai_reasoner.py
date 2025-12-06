"""
ai_reasoner.py

Defensive-only LLM analysis for the attack graph.

Produces:
- risk summary
- prioritized remediation plan
- detection ideas and SIEM rules suggestions

Explicitly forbidden:
- exploit instructions
- attack commands
- step-by-step compromise guidance
"""

import os
from typing import List, Dict, Optional

try:
    from openai import OpenAI

    _client_available = True
except Exception:
    _client_available = False


def _build_prompt(graph_summary: str, request_type: str = "mitigation") -> List[Dict[str, str]]:
    """
    Build a safe system+user prompt that ONLY talks about defensive actions.
    """
    system = (
        "You are an AI assistant that helps defenders secure computer networks. "
        "You must NOT provide exploit instructions, exploit commands, or step-by-step "
        "guidance for compromising systems. Only analyze risk, produce mitigations, "
        "detection methods, patch/prioritization advice, and recommendations for "
        "defenders and auditors."
    )

    user = f"""
Graph summary:

{graph_summary}

Tasks (pick the most relevant and combine them into a single coherent answer):

1) Provide a concise risk summary for the network (3–5 bullets).
2) Prioritize remediation steps (patches, configuration hardening) — group into:
   - Immediate (0–7 days)
   - Short term (7–30 days)
   - Long term (>30 days).
3) Provide detection recommendations (SIEM rules, telemetry sources, host indicators
   of compromise to monitor).
4) Suggest validation steps to confirm mitigations are effective (tests that do NOT
   exploit systems; focus on read-only checks, configuration reviews, safe scans).
5) Provide a short example of how to communicate the top 3 findings to management
   in plain language.

Remember: do NOT provide any exploit steps or attack commands.
"""
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def analyze_graph_using_openai(
    graph_summary: str,
    api_key: Optional[str] = None,
    model: str = "gpt-4.1-mini",
    max_tokens: int = 800,
    timeout: int = 30,
) -> str:
    """
    Online LLM analysis. Safe: only mitigation/detection guidance.

    api_key:
      - If provided, used directly.
      - If None, attempts to read OPENAI_API_KEY from environment.
    """
    if not _client_available:
        raise RuntimeError(
            "OpenAI client library not available. Install `openai` or use local analysis."
        )

    key = api_key or os.getenv("OPENAI_API_KEY")
    if not key:
        raise RuntimeError(
            "No API key provided. Either pass api_key=... to analyze_graph_using_openai() "
            "or set the OPENAI_API_KEY environment variable."
        )

    client = OpenAI(api_key=key, timeout=timeout)

    messages = _build_prompt(graph_summary)
    resp = client.chat.completions.create(
        model=model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=0.3,
    )

    # For newer SDKs, choices[0].message.content is typical.
    choice = resp.choices[0]
    if hasattr(choice, "message"):
        return getattr(choice.message, "content", "") or ""
    # Fallback for dict-like
    return choice.get("message", {}).get("content", "") or ""


def simple_local_analysis(graph_summary: str) -> str:
    """
    Fallback local summarizer (simple heuristic) if OpenAI is not available
    or the user chooses offline mode.
    """
    lines: List[str] = []

    lines.append("RISK SUMMARY:")
    lines.append("- Several hosts expose services with potential vulnerabilities; prioritize patching.")
    lines.append("- Exposed services can increase lateral movement and data exposure risk.")
    lines.append("- Missing or weak hardening (e.g., defaults, old protocols) may allow easy abuse.")
    lines.append("")
    lines.append("IMMEDIATE ACTIONS (0–7 days):")
    lines.append("- Inventory affected hosts and apply vendor patches or temporarily isolate them.")
    lines.append("- Enforce MFA on remote access and administrative accounts where possible.")
    lines.append("- Restrict management interfaces to dedicated admin networks/VPNs only.")
    lines.append("")
    lines.append("SHORT TERM (7–30 days):")
    lines.append("- Standardize secure baselines for exposed services (SSH, RDP, web, databases).")
    lines.append("- Remove unused services and close unnecessary ports from external exposure.")
    lines.append("- Improve logging on critical systems (auth logs, web logs, firewall logs).")
    lines.append("")
    lines.append("LONG TERM (>30 days):")
    lines.append("- Implement regular vulnerability scanning and patch management cadence.")
    lines.append("- Adopt network segmentation and least-privilege access models.")
    lines.append("- Define playbooks for responding to alerts on critical services.")
    lines.append("")
    lines.append("DETECTION RECOMMENDATIONS:")
    lines.append("- Monitor for unusual authentication patterns (many failures, new locations).")
    lines.append("- Alert on sudden spikes in SMB/DB traffic or large data transfers from servers.")
    lines.append("- Watch for new services listening on unusual ports or changes in binaries/configs.")
    lines.append("")
    lines.append("VALIDATION STEPS (SAFE):")
    lines.append("- Confirm services are patched via vendor bulletins and read-only vuln scans.")
    lines.append("- Verify firewall rules match intended exposure (no unexpected open ports).")
    lines.append("- Perform configuration reviews against hardening guides (CIS, vendor baselines).")
    lines.append("")
    lines.append("MANAGEMENT MESSAGE (EXAMPLE):")
    lines.append(
        "- We identified misconfigurations and unpatched services that increase the likelihood "
        "of unauthorized access. We recommend immediate patching, tighter access controls, "
        "and better monitoring on externally exposed systems."
    )
    lines.append("")
    lines.append("GRAPH CONTEXT (summary provided by tool):")
    lines.append(graph_summary.strip())

    return "\n".join(lines)
