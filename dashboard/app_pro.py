import json
from pathlib import Path
import pandas as pd
import streamlit as st

from data_loader import load_dashboard_data
from visualisations import build_figures, label

st.set_page_config(
    page_title="CMRAF | Research Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.block-container {
    max-width: 1440px;
    padding-top: 2rem;
    padding-bottom: 3rem;
}
[data-testid="stMetric"] {
    border: 1px solid #dbe3ee;
    padding: 18px;
    border-radius: 14px;
    background: #ffffff;
    box-shadow: 0 3px 12px #142c4209;
}
[data-testid="stSidebar"] {background: #e9eff5;}
[data-testid="stSidebar"] h1 {color:#142c42;}
[data-testid="stAppViewContainer"] {background:#f4f7fa;}
[data-testid="stHeader"] {background:#f4f7fa;}
[data-testid="stPlotlyChart"] {background:white;border:1px solid #dbe3ee;border-radius:14px;padding:8px;}
h1,h2,h3 {letter-spacing:-0.025em;}
</style>
""", unsafe_allow_html=True)

try:
    data = load_dashboard_data()
    figures = build_figures(data)
except Exception as exc:
    st.error(f"Data integrity validation failed: {exc}")
    st.stop()

risk = pd.DataFrame(data["rq2_scenarios"])
observations = pd.DataFrame(data["observations"])

live = observations[
    observations["live_experiment_planned"]
]

combined = next(
    r for r in data["rq2_overall"]
    if r["scanner"] == "combined"
)

st.sidebar.title("CMRAF")
st.sidebar.caption("RESEARCH CONSOLE / 2.0")
st.sidebar.caption(
    "Cloud Misconfiguration Risk Assessment Framework"
)

page = st.sidebar.radio(
    "Research navigation",
    [
        "Executive overview",
        "Scanner performance",
        "Risk assessment",
        "Scenario explorer",
        "Risk simulator",
        "Sensitivity analysis",
        "Academic gallery",
        "Evidence and methodology"
    ]
)

st.sidebar.divider()
st.sidebar.caption("MSc Cyber Security")
st.sidebar.caption("Validated experimental dataset")
st.sidebar.caption("Offline research artefact")

def chart(name):
    fig = figures[name]
    fig.update_layout(paper_bgcolor="white", plot_bgcolor="white", font=dict(color="#142c42", family="Arial"))
    st.plotly_chart(
        fig,
        key=name,
        theme=None,
        width="stretch",
        config={
            "displaylogo": False,
            "toImageButtonOptions": {
                "format": "png",
                "filename": name,
                "scale": 4
            }
        }
    )

def table_download(frame, filename):

    st.dataframe(
        frame,
        width="stretch",
        hide_index=True
    )

    st.download_button(
        "Download CSV",
        frame.to_csv(index=False).encode(),
        file_name=filename,
        mime="text/csv",
        key=filename
    )

if page == "Executive overview":

    st.title("Cloud Misconfiguration Risk Assessment")
    st.caption(
        "Comparative scanner evaluation and risk prioritisation"
    )

    cols = st.columns(4)

    cols[0].metric("Live scenarios", int((risk["assessment_scope"] == "LIVE").sum()), help="17 live and 3 static-only scenarios")

    cols[1].metric("Planned observations", len(observations), help="306 live and 54 safety-restricted observations")

    cols[2].metric(
        "Combined detection",
        f'{data["rq1_gaps"]["combined_operational_coverage"]:.2%}'
    )

    cols[3].metric(
        "Combined RWDC",
        f'{combined["risk_weighted_detection_coverage"]:.2%}'
    )

    st.info(
        "Conditional accuracy applies only to valid binary "
        "classifications. Unclassified observations remain "
        "visible in operational coverage calculations."
    )

    left, right = st.columns(2)

    with left:
        chart("F01_observation_distribution")

    with right:
        chart("F07_combined_coverage")

    chart("F10_risk_weighted_coverage")

    st.subheader("Priority coverage gaps")

    gaps = risk[
        (risk["assessment_scope"] == "LIVE")
        & (risk["combined_detection"] == 0)
    ].sort_values("risk_score", ascending=False)

    table_download(
        gaps[[
            "scenario_id",
            "scenario_name",
            "risk_score",
            "risk_level"
        ]],
        "cmraf_priority_gaps.csv"
    )

elif page == "Scanner performance":

    st.title("RQ1 — Comparative scanner performance")

    chart("F02_scanner_performance")
    chart("F03_confusion_matrices")
    chart("F04_service_detection")

    st.subheader("Performance metrics")

    metrics = pd.DataFrame(data["rq1_overall"])

    metrics["scanner"] = metrics["scanner"].map(label)

    table_download(metrics, "cmraf_scanner_metrics.csv")

    chart("F05_scenario_detection_heatmap")
    chart("F06_unclassified_reasons")
    chart("F07_combined_coverage")

    st.warning(
        "Missing, stale, unsupported and non-equivalent "
        "evaluations are not automatically false negatives."
    )

elif page == "Risk assessment":

    st.title("RQ2 — Risk assessment and prioritisation")

    st.caption(
        "Predefined likelihood–impact scores represent "
        "hypothetical production conditions."
    )

    a, b, c = st.columns(3)

    a.metric("Total risk weight", int(risk["risk_score"].sum()))

    b.metric(
        "Live risk weight",
        int(risk[
            risk["assessment_scope"] == "LIVE"
        ]["risk_score"].sum())
    )

    c.metric(
        "Critical scenarios",
        int((risk["risk_level"] == "CRITICAL").sum())
    )

    chart("F08_risk_matrix")
    chart("F09_scenario_risk_ranking")
    chart("F10_risk_weighted_coverage")
    chart("F11_service_risk_coverage")
    chart("F12_critical_detection")
    chart("F14_portfolio_comparison")

    st.subheader("Risk register")

    levels = st.multiselect(
        "Risk severity",
        ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )

    scope = st.selectbox(
        "Assessment scope",
        ["ALL", "LIVE", "STATIC_ONLY"]
    )

    filtered = risk[risk["risk_level"].isin(levels)]

    if scope != "ALL":
        filtered = filtered[
            filtered["assessment_scope"] == scope
        ]

    table_download(
        filtered.sort_values(
            "risk_score", ascending=False
        ),
        "cmraf_risk_register.csv"
    )

elif page == "Risk simulator":

    st.title("Interactive risk simulator")

    st.caption(
        "Exploratory calculator only. "
        "Original research scores remain unchanged."
    )

    left, right = st.columns(2)

    likelihood = left.slider(
        "Likelihood", 1, 5, 4
    )

    impact = right.slider(
        "Impact", 1, 5, 5
    )

    score = likelihood * impact

    severity = (
        "Critical" if score >= 20
        else "High" if score >= 12
        else "Medium" if score >= 5
        else "Low"
    )

    st.metric("Calculated risk score", f"{score}/25")
    st.write("Risk classification:", severity)
    st.progress(score / 25, text=f"Ordinal risk score: {score} of 25")
    st.caption("Low 1–4 · Medium 5–11 · High 12–19 · Critical 20–25. Not an estimated probability of attack.")
    chart("F08_risk_matrix")

elif page == "Scenario explorer":

    st.title("Interactive scenario explorer")

    service = st.selectbox(
        "AWS service", ["ALL", "IAM", "S3", "VPC"]
    )

    subset = risk

    if service != "ALL":
        subset = subset[subset["service"] == service]

    scenario = st.selectbox(
        "Scenario",
        subset["scenario_id"].tolist()
    )

    record = subset[
        subset["scenario_id"] == scenario
    ].iloc[0]

    st.subheader(record["scenario_name"])

    a, b, c, d = st.columns(4)

    a.metric("Likelihood", int(record["likelihood"]))
    b.metric("Impact", int(record["impact"]))
    c.metric("Risk score", int(record["risk_score"]))
    d.metric("Severity", record["risk_level"])

    st.write("Assessment scope:", record["assessment_scope"])
    st.write(record["production_assumptions"])

    selected = observations[
        observations["scenario_id"] == scenario
    ]

    scanner = st.selectbox(
        "Scanner",
        ["ALL", "prowler", "scoutsuite", "securityhub"]
    )

    if scanner != "ALL":
        selected = selected[
            selected["scanner"] == scanner
        ]

    state = st.selectbox(
        "Configuration state",
        ["ALL", "SECURE", "INSECURE"]
    )

    if state != "ALL":
        selected = selected[
            selected["intended_state"] == state
        ]

    columns = [
        "observation_id",
        "scanner",
        "intended_state",
        "repetition",
        "status",
        "expected_label",
        "predicted_label",
        "outcome"
    ]

    table_download(
        selected[columns],
        f"{scenario}_observations.csv"
    )

    st.subheader("Original scenario specification")

    for item in data["catalogue"]:
        if item["scenario_id"] == scenario:
            st.json(item)

    st.subheader("Security control and evidence mapping")

    for item in data["mapping"]:
        if item["scenario_id"] == scenario:
            st.json(item)

    if record["assessment_scope"] == "STATIC_ONLY":

        st.warning(
            "This scenario was not deployed because of "
            "experimental safety restrictions."
        )

        static = [
            r for r in data["static"]
            if r["scenario_id"] == scenario
        ]

        st.json(static)

elif page == "Sensitivity analysis":

    st.title("Risk model sensitivity")

    chart("F13_risk_sensitivity")

    table_download(
        pd.DataFrame(data["rq2_weighting"]),
        "cmraf_weighting_sensitivity.csv"
    )

    st.subheader("Semantic scope sensitivity")

    st.caption(
        "Supplementary analysis excluding IAM-01 and VPC-05 "
        "because of identified fixture-equivalence limitations."
    )

    table_download(
        pd.DataFrame(data["rq2_scope"]),
        "cmraf_scope_sensitivity.csv"
    )

    st.write(
        "Ranking stable across evaluated weighting models:",
        data["rq2_sensitivity"]["ranking_stable"]
    )

elif page == "Academic gallery":
    st.title("Academic figure library")
    st.caption("Publication-ready figures and methodological diagrams. Original exports are preserved.")
    root = Path(__file__).resolve().parents[1] / "results" / "final" / "academic_figures"
    files = sorted((root / "png").glob("*.png"))
    st.metric("Available visualisations", len(files))
    if not files:
        st.warning("Run the academic figure generator first.")
    else:
        group = st.radio("Collection", ["All", "Statistical figures", "Methodology diagrams"], horizontal=True)
        shown = [p for p in files if group == "All" or p.name.startswith("F" if group == "Statistical figures" else "D")]
        if shown:
            chosen = st.selectbox("Select visualisation", shown, format_func=lambda p: p.stem.replace("_", " "))
            st.image(str(chosen), width="stretch")
            for col, ext, mime in zip(st.columns(3), ["png", "svg", "pdf"], ["image/png", "image/svg+xml", "application/pdf"]):
                path = root / ext / (chosen.stem + "." + ext)
                if path.is_file():
                    col.download_button("Download " + ext.upper(), path.read_bytes(), path.name, mime, key="gallery_" + ext)
            st.caption("PNG: high-resolution raster. SVG and PDF: vector exports.")
        else:
            st.info("No figures in this collection.")
        captions = root / "captions.txt"
        if captions.is_file():
            with st.expander("Academic captions"):
                st.text(captions.read_text(encoding="utf-8-sig"))
                st.download_button("Download captions", captions.read_bytes(), captions.name)
        manifest = root / "figure_manifest.json"
        if manifest.is_file():
            st.download_button("Download figure manifest", manifest.read_bytes(), manifest.name, "application/json")

elif page == "Evidence and methodology":

    st.title("Evidence, integrity and methodology")

    st.success("Source data integrity checks passed")

    st.subheader("Dataset provenance")
    st.json(data["provenance"])

    st.subheader("Source file fingerprints")

    table_download(
        pd.DataFrame([
            {"file": k, "sha256": v}
            for k, v in data["file_hashes"].items()
        ]),
        "cmraf_source_fingerprints.csv"
    )

    st.subheader("Research limitations")

    st.markdown("""
- Selected experimental scenarios do not represent
  population-wide AWS misconfiguration prevalence.
- Repeated observations are not assumed to be independent.
- Conditional accuracy excludes unclassified observations.
- Safety-restricted configurations were assessed separately.
- Risk scores are ordinal prioritisation weights.
- Detection does not establish successful remediation.
- Findings are limited to the evaluated scanner versions,
  controls, configuration fixtures and observation windows.
""")

    st.subheader("Metric definitions")

    st.latex(r"Accuracy = \frac{TP+TN}{TP+TN+FP+FN}")

    st.latex(
        r"ODC = \frac{TP}{\mathrm{All\ live\ insecure\ observations}}"
    )

    st.latex(
        r"RWDC = \frac{\sum_i R_i D_i}{\sum_i R_i}"
    )

st.divider()
st.caption(
    "CMRAF | MSc Cyber Security Research Artefact | "
    "No live AWS connection required"
)