# gui.py (Tool 1 – updated: no sample button, fixed theme/reset, service versions supported)

import os
import json
import tempfile
import time
from typing import Any, Dict

import streamlit as st
import streamlit.components.v1 as components
import networkx as nx

from scanner import parse_nmap_xml
from graph_builder import DefensiveGraphBuilder
from attack_graph import (
    export_graph_for_visualization,
    collect_high_risk_vulns,
    list_paths_to_outcomes,
    host_risk_summary,
    graph_to_dict,
)
from ai_reasoner import analyze_graph_using_openai, simple_local_analysis

st.set_page_config(
    page_title="Defensive Attack-Path Simulator",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# -----------------------
# Small CSS + theme toggle
# -----------------------
def _inject_css(dark: bool):
    if dark:
        css = """
        <style>
        .stApp { background-color: #0e1117; color: #e6eef3; }
        .stButton>button { background-color:#2b6cb0; color:white; }
        .stFileUploader>div { background-color:#111316; }
        .stTextArea>div>div>textarea { background-color:#0b0d10; color: #e6eef3; }
        </style>
        """
    else:
        css = """
        <style>
        .stApp { background-color: #f8fafc; color: #0b1220; }
        .stButton>button { background-color:#0d6efd; color:white; }
        </style>
        """
    # inject into main page, not iframe
    st.markdown(css, unsafe_allow_html=True)



# default theme in session
if "dark_mode" not in st.session_state:
    st.session_state["dark_mode"] = False

st.title("Defensive Attack-Path Simulator & Mitigation Planner (Tool 1)")

# Top-level action bar
col_top1, col_top2, col_top3 = st.columns([3, 1, 1])
with col_top1:
    st.markdown(
        "Upload an **Nmap XML** file to build a defensive graph → "
        "visualize → run AI *defensive* analysis."
    )
with col_top2:
    if st.button(
        "Switch to Dark Mode" if not st.session_state["dark_mode"] else "Switch to Light Mode"
    ):
        st.session_state["dark_mode"] = not st.session_state["dark_mode"]
with col_top3:
    if st.button("Reset Session"):
        st.session_state.clear()
        st.rerun()

_inject_css(st.session_state["dark_mode"])

# Sidebar compact settings
with st.sidebar:
    st.header("Quick Settings")
    top_n = st.slider("Top CVEs to display", min_value=5, max_value=50, value=10, step=1)
    run_llm = st.checkbox("Use OpenAI for analysis", value=False)
    api_key = st.text_input(
        "OpenAI API Key",
        type="password",
        help="Optional: leave blank to use OPENAI_API_KEY env var",
    )
    model_name = st.text_input("Model name", "gpt-4.1-mini")
    max_tokens = st.slider("Max tokens", min_value=200, max_value=2000, value=800, step=100)
    st.markdown(
        "This app only provides **defensive** recommendations (risk, mitigation, detection). "
        "It does **not** output exploit steps."
    )

    st.markdown("### Visualization quick filters")
    severity_filter = st.selectbox(
        "Min severity to show in vuln table",
        options=["any", "critical", "high", "medium", "low"],
        index=0,
    )
    host_search = st.text_input("Host/CVE filter (partial match)")


# Tabs
tabs = st.tabs(["Upload", "Visualization", "Analysis", "Reports", "Settings"])

# -----------------------
# Upload Tab
# -----------------------
with tabs[0]:
    st.header("1. Upload & Parse Nmap XML")
    uploaded = st.file_uploader("Upload nmap XML", type=["xml"])

    xml_path = None
    if uploaded:
        tf = tempfile.NamedTemporaryFile(delete=False, suffix=".xml")
        tf.write(uploaded.read())
        tf.close()
        xml_path = tf.name

    if xml_path:
        st.info(f"Parsing: {xml_path}")
        progress = st.progress(0)
        try:
            with st.spinner("Parsing XML and building graph..."):
                parsed = parse_nmap_xml(xml_path)
                time.sleep(0.05)
                progress.progress(30)
                hosts = parsed.get("hosts", {})
                time.sleep(0.05)
                progress.progress(60)
                builder = DefensiveGraphBuilder()
                G = builder.build_from_scan(parsed)
                time.sleep(0.05)
                progress.progress(90)
                st.session_state["parsed"] = parsed
                st.session_state["graph"] = G
                progress.progress(100)
                st.success("Parsing and graph build complete.")
        except Exception as e:
            st.error(f"Failed to parse XML: {e}")
            st.stop()

        col1, col2, col3 = st.columns(3)
        col1.metric("Hosts parsed", len(hosts))
        col2.metric("Nodes", G.number_of_nodes())
        col3.metric("Edges", G.number_of_edges())

        st.subheader("Parsed hosts (click to inspect)")
        host_list = list(hosts.keys())
        sel_host = st.selectbox("Select host to inspect", options=["(none)"] + host_list)
        if sel_host and sel_host != "(none)":
            st.json(hosts.get(sel_host))

# -----------------------
# Visualization Tab
# -----------------------
with tabs[1]:
    st.header("2. Visualization & Risk Views")
    if "graph" not in st.session_state:
        st.info("No graph in memory. Upload an Nmap XML in the Upload tab.")
    else:
        G: nx.DiGraph = st.session_state["graph"]

        # Top CVEs
        st.subheader("Top high-risk CVEs (heuristic)")
        top_vulns = collect_high_risk_vulns(G, top_n=top_n)

        def _passes_filters(v: Dict[str, Any]) -> bool:
            if severity_filter != "any":
                sev = (v.get("severity") or "").lower()
                order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
                if order.get(sev, 0) < order.get(severity_filter, 0):
                    return False
            if host_search:
                if host_search not in (v.get("ip") or "") and host_search.upper() not in (
                    v.get("cve") or ""
                ):
                    return False
            return True

        filtered = [v for v in top_vulns if _passes_filters(v)]
        st.write(f"Showing {len(filtered)} of top {len(top_vulns)} (filters applied).")
        st.dataframe(filtered, use_container_width=True)

        # Host risk summary
        st.subheader("Host Risk Summary (aggregated)")
        hosts_risk = host_risk_summary(G, top_n=50)
        st.dataframe(hosts_risk, use_container_width=True)

        # Path explorer
        with st.expander("Sample defensive paths (host → outcome)"):
            paths = list_paths_to_outcomes(G, max_paths=20)
            if paths:
                for p in paths:
                    st.write(" → ".join(p))
            else:
                st.write("No host-to-outcome paths found in the current graph.")

        # Export visualization (pyvis)
        st.markdown("**Export & Embed graph**")
        html_out = "defensive_graph.html"
        if st.button("Generate visualization HTML (pyvis)"):
            try:
                with st.spinner("Generating visualization (pyvis)..."):
                    export_graph_for_visualization(G, out_html=html_out)
                st.success(f"Visualization written to {html_out}")
                st.session_state["viz_html"] = html_out
            except Exception as e:
                st.error(f"Failed to export visualization: {e}")

        if "viz_html" in st.session_state and os.path.exists(st.session_state["viz_html"]):
            st.markdown("**Preview visualization**")
            html = open(st.session_state["viz_html"], "r", encoding="utf-8").read()
            components.html(html, height=650, scrolling=True)

# -----------------------
# Analysis Tab
# -----------------------
with tabs[2]:
    st.header("3. AI Analysis (Mitigations & Detections)")
    if "graph" not in st.session_state:
        st.info("No graph in memory. Upload an Nmap XML in the Upload tab.")
    else:
        G = st.session_state["graph"]
        hosts = st.session_state["parsed"].get("hosts", {})
        st.subheader("Graph summary (editable)")
        top_cves = [
            v.get("cve") for v in collect_high_risk_vulns(G, top_n=top_n) if v.get("cve")
        ]
        graph_summary = (
            f"Hosts: {len(hosts)}\n"
            f"Top CVEs: {top_cves}\n"
            f"Total nodes: {G.number_of_nodes()}, edges: {G.number_of_edges()}"
        )
        summary_input = st.text_area(
            "Graph summary (input to AI)", value=graph_summary, height=140
        )

        if st.button("Run analysis"):
            try:
                with st.spinner("Running analysis (defensive-only)..."):
                    if run_llm:
                        result = analyze_graph_using_openai(
                            summary_input,
                            api_key=api_key or None,
                            model=model_name,
                            max_tokens=max_tokens,
                        )
                    else:
                        result = simple_local_analysis(summary_input)
                    st.session_state["analysis_result"] = result
                st.success("Analysis complete.")
            except Exception as e:
                st.error("Error running AI analysis: " + str(e))

        if "analysis_result" in st.session_state:
            st.subheader("Analysis output")
            st.text_area(
                "Analysis output (read-only)",
                value=st.session_state["analysis_result"],
                height=400,
            )
            st.markdown("**Management brief (copyable)**")
            mgmt = "\n".join(st.session_state["analysis_result"].splitlines()[:6])
            st.code(mgmt)

# -----------------------
# Reports Tab
# -----------------------
with tabs[3]:
    st.header("4. Reports & Exports")
    if "graph" not in st.session_state:
        st.info("No graph available to export.")
    else:
        G = st.session_state["graph"]
        parsed = st.session_state["parsed"]

        st.subheader("Downloadable assets")

        def build_graph_payload(G: nx.DiGraph, parsed_scan: Dict[str, Any]) -> bytes:
            payload = graph_to_dict(G)
            payload["parsed_scan"] = parsed_scan
            return json.dumps(payload, indent=2).encode("utf-8")

        graph_bytes = build_graph_payload(G, parsed)
        st.download_button(
            "Download graph JSON",
            data=graph_bytes,
            file_name="defensive_graph.json",
            mime="application/json",
        )

        if "viz_html" in st.session_state and os.path.exists(st.session_state["viz_html"]):
            with open(st.session_state["viz_html"], "rb") as f:
                html_bytes = f.read()
            st.download_button(
                "Download visualization HTML",
                data=html_bytes,
                file_name="defensive_graph.html",
                mime="text/html",
            )
        else:
            st.info(
                "Generate visualization HTML in the Visualization tab to enable HTML download."
            )

        if "analysis_result" in st.session_state:
            st.download_button(
                "Download analysis (txt)",
                data=st.session_state["analysis_result"].encode("utf-8"),
                file_name="analysis.txt",
                mime="text/plain",
            )

# -----------------------
# Settings Tab
# -----------------------
with tabs[4]:
    st.header("5. Settings & About (Tool 1)")
    st.markdown(
        """
        **Purpose**

        Tool 1 turns an Nmap XML scan into a defensive attack graph and AI-assisted
        mitigation/detection plan. It is intentionally **defensive-only**:
        it does *not* provide exploit commands or offensive guidance.
        """
    )
    st.markdown("**Modules used:**")
    st.write("- scanner.py (Nmap XML parser)")
    st.write("- graph_builder.py (builds directed graph)")
    st.write("- attack_graph.py (visualization + heuristics + host risk)")
    st.write("- ai_reasoner.py (safe LLM / offline analysis)")
    st.markdown(
        "If you want to integrate Tool 1 with Tool 2 (Nmap→CVE→MITRE pipeline), "
        "we can add buttons to open Tool 2 for the same scan."
    )
