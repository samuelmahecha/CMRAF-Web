# CMRAF Research Console 2.0

Cloud Misconfiguration Risk Assessment Framework

MSc Cyber Security Research Artefact
Author: Samuel Mahecha
Northumbria University

## Overview

An interactive research artefact for comparative
cloud security scanner evaluation and risk assessment.

## Experimental scope

- 20 misconfiguration scenarios
- 17 live experimental scenarios
- 3 static-only scenarios
- 360 planned observations
- Prowler, Scout Suite and AWS Security Hub
- 18 academic figures and methodological diagrams

## Local execution

Python 3.12 is recommended.

Create a virtual environment:

    python -m venv .venv

Activate the environment on Windows:

    .venv\Scripts\activate

Install dependencies:

    pip install -r requirements.txt

Launch the application:

    streamlit run dashboard/app_pro.py

## Reproducibility

The application uses preserved experimental datasets,
precomputed analytical results and SHA-256 integrity
checks.

No AWS credentials or active cloud infrastructure
are required.

This release reproduces the analytical interface,
not the original live AWS experiments.

## Research limitations

Conditional accuracy applies only to classified
observations. Static-only scenarios are excluded
from live scanner performance calculations.

Risk scores are ordinal assessments under assumed
production conditions.
