import json
import csv
import hashlib

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

METRICS = ROOT / "results/final/metrics"

SOURCE = ROOT / "results/final/cmraf_final_observations.json"

RISK = ROOT / (
    "documentation/experimental/"
    "scenario_risk_assessment.csv"
)

CATALOGUE = ROOT / (
    "documentation/experimental/"
    "scenario_catalogue.csv"
)

MAPPING = ROOT / (
    "documentation/experimental/"
    "scenario_evidence_mapping.csv"
)

STATIC = ROOT / (
    "results/normalised/static_assessment/"
    "static_assessment_results.json"
)

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def read_json(path):
    return json.loads(path.read_text())

def read_csv(path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def require(condition, message):
    if not condition:
        raise ValueError(message)

def load_dashboard_data():

    validation = read_json(
        METRICS / "dataset_validation.json"
    )

    provenance = read_json(
        METRICS / "rq2_provenance.json"
    )

    require(
        all(validation["checks"].values()),
        "Dataset validation checks failed"
    )

    require(
        validation["ground_truth_harmonisation_verified"],
        "Ground truth harmonisation not verified"
    )

    require(
        sha256(SOURCE) == validation["source_sha256"],
        "Observation dataset integrity mismatch"
    )

    require(
        sha256(SOURCE) ==
        provenance["observation_dataset_sha256"],
        "RQ2 observation provenance mismatch"
    )

    require(
        sha256(RISK) == provenance["risk_model_sha256"],
        "Original risk model integrity mismatch"
    )

    require(
        sha256(METRICS / "rq1_detection_matrix.json") ==
        provenance["detection_matrix_sha256"],
        "Detection matrix integrity mismatch"
    )

    files = {
        "rq1_overall": "rq1_overall_metrics.json",
        "rq1_service": "rq1_service_metrics.json",
        "rq1_scenario": "rq1_scenario_metrics.json",
        "rq1_reasons": "rq1_unclassified_reasons.json",
        "rq1_aggregation": "rq1_scenario_state_aggregation.json",
        "rq1_matched": "rq1_common_classifiable_subset.json",
        "rq1_pairwise": "rq1_pairwise_operational_comparison.json",
        "rq1_matrix": "rq1_detection_matrix.json",
        "rq1_gaps": "rq1_coverage_gaps.json",
        "rq2_overall": "rq2_overall_metrics.json",
        "rq2_service": "rq2_service_metrics.json",
        "rq2_severity": "rq2_severity_metrics.json",
        "rq2_scenarios": "rq2_scenario_risk_results.json",
        "rq2_portfolios": "rq2_scanner_portfolios.json",
        "rq2_weighting": "rq2_weighting_sensitivity.json",
        "rq2_scope": "rq2_scope_sensitivity.json",
        "rq2_sensitivity": "rq2_sensitivity_summary.json",
        "harmonisation": "ground_truth_harmonisation.json"
    }

    data = {
        key: read_json(METRICS / filename)
        for key, filename in files.items()
    }

    data.update({
        "observations": read_json(SOURCE),
        "catalogue": read_csv(CATALOGUE),
        "mapping": read_csv(MAPPING),
        "original_risk": read_csv(RISK),
        "static": read_json(STATIC),
        "validation": validation,
        "provenance": provenance
    })

    expected_counts = {
        "observations": 360,
        "catalogue": 20,
        "mapping": 20,
        "original_risk": 20,
        "static": 6,
        "rq1_overall": 3,
        "rq1_service": 9,
        "rq1_scenario": 51,
        "rq1_aggregation": 102,
        "rq1_matrix": 17,
        "rq2_overall": 4,
        "rq2_service": 12,
        "rq2_scenarios": 20,
        "rq2_portfolios": 7,
        "rq2_weighting": 20,
        "rq2_scope": 4
    }

    for key, expected in expected_counts.items():

        require(
            len(data[key]) == expected,
            f"{key}: unexpected record count"
        )

    live = [
        r for r in data["observations"]
        if r["live_experiment_planned"]
    ]

    classified = [
        r for r in live
        if r["predicted_label"] is not None
    ]

    require(len(live) == 306, "Invalid live scope")

    require(
        len(classified) == 174,
        "Invalid classified observation count"
    )

    require(
        len(data["observations"]) - len(live) == 54,
        "Invalid restricted observation count"
    )

    require(
        sum(r["risk_score"] for r in data["rq2_scenarios"])
        == 286,
        "Risk model total mismatch"
    )

    require(
        sum(
            r["risk_score"]
            for r in data["rq2_scenarios"]
            if r["assessment_scope"] == "LIVE"
        ) == 221,
        "Live risk model total mismatch"
    )

    require(
        all(
            not r["eligible_live_metrics"]
            for r in data["static"]
        ),
        "Static assessment included in live metrics"
    )

    data["file_hashes"] = {
        str(path.relative_to(ROOT)): sha256(path)
        for path in [
            SOURCE,
            RISK,
            CATALOGUE,
            MAPPING,
            STATIC,
            *[
                METRICS / name
                for name in files.values()
            ]
        ]
    }

    return data

if __name__ == "__main__":

    data = load_dashboard_data()

    print("=== CMRAF DASHBOARD DATA INTEGRATION ===")

    for key, value in data.items():

        if isinstance(value, list):
            print(key, ":", len(value), "records")

    print("\n=== DATA INTEGRITY SUMMARY ===")

    print("Planned observations: 360")
    print("Live observations: 306")
    print("Validated classifications: 174")
    print("Unclassified live observations: 132")
    print("Safety-restricted observations: 54")
    print("Static assessment records: 6")
    print("Original risk weight: 286")
    print("Live risk weight: 221")
    print("Source files indexed:", len(data["file_hashes"]))
    print("Live AWS API calls: 0")
    print("Dashboard data integration: COMPLETE")
