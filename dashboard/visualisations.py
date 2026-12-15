import numpy as np
import pandas as pd
import plotly.graph_objects as go

from collections import Counter
from plotly.subplots import make_subplots

NAMES = {
    "prowler": "Prowler",
    "scoutsuite": "Scout Suite",
    "securityhub": "Security Hub",
    "combined": "Combined",
    "combined_detection": "Combined"
}

SCANNERS = ["prowler", "scoutsuite", "securityhub"]

COLORS = [
    "#2563EB",
    "#0D9488",
    "#D97706",
    "#64748B"
]

RISK_COLORS = {
    "CRITICAL": "#B91C1C",
    "HIGH": "#EA580C",
    "MEDIUM": "#EAB308",
    "LOW": "#16A34A"
}

def label(value):
    return NAMES.get(value, value)

def pct(value):
    return None if value is None else 100 * value

def style(fig, title, height=480):

    fig.update_layout(
        title=dict(text=title, x=0.02),
        template="plotly_white",
        font=dict(family="Arial", size=13, color="#172033"),
        paper_bgcolor="white",
        plot_bgcolor="white",
        colorway=COLORS,
        height=height,
        margin=dict(l=70, r=35, t=85, b=85),
        legend=dict(
            orientation="h",
            y=-0.18,
            x=0
        ),
        hoverlabel=dict(bgcolor="white")
    )

    return fig

def bars(title, categories, series, percentage=False):

    fig = go.Figure()

    for i, (name, values) in enumerate(series.items()):

        fig.add_trace(go.Bar(
            name=name,
            x=categories,
            y=values,
            marker_color=COLORS[i % len(COLORS)],
            text=[
                "" if v is None else
                f"{v:.1f}%" if percentage else str(v)
                for v in values
            ],
            textposition="outside",
            cliponaxis=False
        ))

    fig.update_layout(barmode="group")

    if percentage:
        fig.update_yaxes(
            range=[0, 115],
            ticksuffix="%"
        )

    return style(fig, title)

def build_figures(data):

    figures = {}

    overall = data["rq1_overall"]
    risk = data["rq2_scenarios"]
    rw = data["rq2_overall"]

    scanner_names = [
        label(r["scanner"]) for r in overall
    ]

    # F01: Experimental distribution

    observations = data["observations"]

    live = [
        r for r in observations
        if r["live_experiment_planned"]
    ]

    classified = sum(
        r["predicted_label"] is not None
        for r in live
    )

    fig = go.Figure(go.Pie(
        labels=[
            "Validated classifications",
            "Unclassified live observations",
            "Safety-restricted observations"
        ],
        values=[
            classified,
            len(live) - classified,
            len(observations) - len(live)
        ],
        hole=0.65,
        marker_colors=[
            "#2563EB", "#D97706", "#94A3B8"
        ],
        textinfo="value+percent"
    ))

    fig.add_annotation(
        text=f"<b>{len(observations)}</b>",
        x=0.5, y=0.5,
        showarrow=False,
        font_size=30
    )

    figures["F01_observation_distribution"] = style(
        fig, "Experimental observation distribution"
    )

    # F02: Conditional versus operational

    figures["F02_scanner_performance"] = bars(
        "Conditional accuracy and operational coverage",
        scanner_names,
        {
            "Conditional accuracy": [
                pct(r["conditional_accuracy"])
                for r in overall
            ],
            "Operational detection coverage": [
                pct(r["operational_detection_coverage"])
                for r in overall
            ]
        },
        percentage=True
    )

    # F03: Confusion matrices

    fig = make_subplots(
        rows=1,
        cols=3,
        subplot_titles=scanner_names
    )

    max_count = max(
        r[k]
        for r in overall
        for k in ("tp", "tn", "fp", "fn")
    )

    for i, r in enumerate(overall):

        z = [
            [r["tn"], r["fp"]],
            [r["fn"], r["tp"]]
        ]

        fig.add_trace(go.Heatmap(
            z=z,
            x=["Secure", "Insecure"],
            y=["Secure", "Insecure"],
            text=z,
            texttemplate="%{text}",
            colorscale="Blues",
            zmin=0,
            zmax=max_count,
            showscale=i == 2
        ), row=1, col=i+1)

        fig.update_xaxes(
            title_text="Predicted",
            row=1, col=i+1
        )

        fig.update_yaxes(
            autorange="reversed",
            title_text="Actual" if i == 0 else "",
            row=1, col=i+1
        )

    figures["F03_confusion_matrices"] = style(
        fig, "Confusion matrices — classified observations only"
    )

    # F04: Service-level detection

    service_lookup = {
        (r["scanner"], r["service"]): r
        for r in data["rq1_service"]
    }

    services = ["IAM", "S3", "VPC"]

    figures["F04_service_detection"] = bars(
        "Operational detection coverage by service",
        services,
        {
            label(s): [
                pct(service_lookup[(s, service)][
                    "operational_detection_coverage"
                ])
                for service in services
            ]
            for s in SCANNERS
        },
        percentage=True
    )

    # F05: Scenario detection matrix

    ordered = sorted(
        risk, key=lambda r: r["scenario_id"]
    )

    z = []
    text = []

    for r in ordered:

        z.append([
            -1 if r[s] is None else r[s]
            for s in SCANNERS
        ])

        text.append([
            "Restricted" if r[s] is None
            else "Detected" if r[s] == 1
            else "No detection"
            for s in SCANNERS
        ])

    fig = go.Figure(go.Heatmap(
        z=z,
        x=[label(s) for s in SCANNERS],
        y=[r["scenario_id"] for r in ordered],
        text=text,
        texttemplate="%{text}",
        hovertemplate="%{y}<br>%{x}<br>%{text}<extra></extra>",
        zmin=-1,
        zmax=1,
        colorscale=[
            [0.0, "#CBD5E1"],
            [0.249, "#CBD5E1"],
            [0.25, "#FCD34D"],
            [0.749, "#FCD34D"],
            [0.75, "#86EFAC"],
            [1.0, "#86EFAC"]
        ],
        showscale=False
    ))

    fig.update_yaxes(autorange="reversed")

    figures["F05_scenario_detection_heatmap"] = style(
        fig, "Scenario-level detection matrix", 850
    )

    # F06: Unclassified reasons

    reasons = Counter(
        r["status"] for r in live
        if r["predicted_label"] is None
    )

    items = sorted(
        reasons.items(), key=lambda x: x[1]
    )

    fig = go.Figure(go.Bar(
        x=[v for k, v in items],
        y=[k.replace("_", " ").title() for k, v in items],
        orientation="h",
        marker_color="#64748B",
        text=[v for k, v in items],
        textposition="outside"
    ))

    fig.update_layout(margin=dict(l=260))

    figures["F06_unclassified_reasons"] = style(
        fig, "Reasons for unclassified live observations", 520
    )

    figures["F06_unclassified_reasons"].update_layout(
        margin=dict(l=270)
    )

    # F07: Combined coverage

    live_risk = [
        r for r in risk
        if r["assessment_scope"] == "LIVE"
    ]

    groups = SCANNERS + ["combined_detection"]

    figures["F07_combined_coverage"] = bars(
        "Individual and combined scenario detection",
        [label(s) for s in groups],
        {
            "Operational coverage": [
                100 * sum(r[s] == 1 for r in live_risk)
                / len(live_risk)
                for s in groups
            ]
        },
        percentage=True
    )

    # F08: Likelihood-impact risk matrix

    cells = Counter(
        (r["likelihood"], r["impact"])
        for r in risk
    )

    scores = [
        [l * i for i in range(1, 6)]
        for l in range(1, 6)
    ]

    severity = [
        [
            3 if score >= 20
            else 2 if score >= 12
            else 1 if score >= 5
            else 0
            for score in row
        ]
        for row in scores
    ]

    cell_text = [
        [
            f"{l*i}<br>n={cells[(l,i)]}"
            for i in range(1, 6)
        ]
        for l in range(1, 6)
    ]

    hover = [
        [
            ", ".join(
                r["scenario_id"] for r in risk
                if r["likelihood"] == l
                and r["impact"] == i
            ) or "No scenarios"
            for i in range(1, 6)
        ]
        for l in range(1, 6)
    ]

    fig = go.Figure(go.Heatmap(
        z=severity,
        x=[1, 2, 3, 4, 5],
        y=[1, 2, 3, 4, 5],
        text=cell_text,
        customdata=hover,
        texttemplate="%{text}",
        hovertemplate=(
            "Impact: %{x}<br>"
            "Likelihood: %{y}<br>"
            "%{customdata}<extra></extra>"
        ),
        zmin=0,
        zmax=3,
        colorscale=[
            [0, "#86EFAC"],
            [0.166, "#86EFAC"],
            [0.167, "#FDE047"],
            [0.499, "#FDE047"],
            [0.5, "#FB923C"],
            [0.833, "#FB923C"],
            [0.834, "#F87171"],
            [1, "#F87171"]
        ],
        showscale=False,
        xgap=3,
        ygap=3
    ))

    fig.update_xaxes(title="Impact", dtick=1)
    fig.update_yaxes(title="Likelihood", dtick=1)

    figures["F08_risk_matrix"] = style(
        fig, "CMRAF likelihood–impact risk matrix", 600
    )

    # F09: Risk ranking

    ranked = sorted(
        risk, key=lambda r: r["risk_score"]
    )

    fig = go.Figure(go.Bar(
        x=[r["risk_score"] for r in ranked],
        y=[r["scenario_id"] for r in ranked],
        orientation="h",
        marker_color=[
            RISK_COLORS[r["risk_level"]]
            for r in ranked
        ],
        text=[
            f'{r["risk_score"]} — {r["assessment_scope"]}'
            for r in ranked
        ],
        textposition="outside",
        customdata=[
            r["scenario_name"] for r in ranked
        ],
        hovertemplate=(
            "%{y}: %{customdata}<br>"
            "Risk score: %{x}<extra></extra>"
        )
    ))

    fig.update_xaxes(range=[0, 35], title="Risk score")

    figures["F09_scenario_risk_ranking"] = style(
        fig, "Risk ranking across all research scenarios", 780
    )

    # F10: Detected and uncovered risk weight

    fig = go.Figure()

    for field, name, color in [
        ("detected_risk_weight", "Detected weight", "#2563EB"),
        ("uncovered_risk_weight", "Uncovered weight", "#D97706")
    ]:

        fig.add_trace(go.Bar(
            x=[label(r["scanner"]) for r in rw],
            y=[r[field] for r in rw],
            name=name,
            marker_color=color,
            text=[r[field] for r in rw],
            textposition="inside"
        ))

    fig.update_layout(barmode="stack")
    fig.update_yaxes(title="Predefined risk weight")

    figures["F10_risk_weighted_coverage"] = style(
        fig, "Detected and uncovered risk weight"
    )

    # F11: Service-level weighted coverage

    weighted_lookup = {
        (r["scanner"], r["service"]): r
        for r in data["rq2_service"]
    }

    figures["F11_service_risk_coverage"] = bars(
        "Risk-weighted detection coverage by service",
        services,
        {
            label(s): [
                pct(weighted_lookup[(s, service)][
                    "risk_weighted_detection_coverage"
                ])
                for service in services
            ]
            for s in SCANNERS + ["combined"]
        },
        percentage=True
    )

    # F12: Critical coverage

    figures["F12_critical_detection"] = bars(
        "Detection coverage of live critical scenarios",
        [label(r["scanner"]) for r in rw],
        {
            "Critical detection coverage": [
                pct(r["critical_detection_coverage"])
                for r in rw
            ]
        },
        percentage=True
    )

    # F13: Risk sensitivity

    sensitivity = pd.DataFrame(data["rq2_weighting"])

    model_names = {
        "BASELINE_LIKELIHOOD_IMPACT": "Baseline",
        "EQUAL_WEIGHTING": "Equal",
        "IMPACT_ONLY": "Impact",
        "LIKELIHOOD_ONLY": "Likelihood",
        "IMPACT_EMPHASIS": "Impact emphasis"
    }

    fig = go.Figure()

    for i, scanner in enumerate(groups):

        subset = sensitivity[
            sensitivity["scanner"] == scanner
        ]

        fig.add_trace(go.Scatter(
            x=[
                model_names.get(m, m)
                for m in subset["model"]
            ],
            y=subset["coverage"] * 100,
            name=label(scanner),
            mode="lines+markers",
            line=dict(color=COLORS[i], width=3),
            marker=dict(size=9)
        ))

    fig.update_yaxes(
        range=[0, 100],
        ticksuffix="%"
    )

    figures["F13_risk_sensitivity"] = style(
        fig, "Sensitivity to alternative risk weighting"
    )

    # F14: Portfolio comparison

    portfolio = sorted(
        data["rq2_portfolios"],
        key=lambda r: r["risk_weighted_detection_coverage"]
    )

    values = [
        pct(r["risk_weighted_detection_coverage"])
        for r in portfolio
    ]

    fig = go.Figure(go.Bar(
        x=values,
        y=[
            " + ".join(
                label(s)
                for s in r["scanner_combination"].split("+")
            )
            for r in portfolio
        ],
        orientation="h",
        marker_color="#0D9488",
        text=[f"{v:.2f}%" for v in values],
        textposition="outside"
    ))

    fig.update_xaxes(range=[0, 115], ticksuffix="%")

    figures["F14_portfolio_comparison"] = style(
        fig, "Risk-weighted scanner portfolio comparison", 520
    )

    figures["F14_portfolio_comparison"].update_layout(
        margin=dict(l=290)
    )

    assert len(figures) == 14

    return figures
