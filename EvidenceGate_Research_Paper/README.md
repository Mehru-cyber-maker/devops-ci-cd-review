# EvidenceGate: research data and reproduction scripts

This folder holds the measurements and scripts behind the EvidenceGate study. The tool itself
(version 0.1.0, the original experimental implementation) is in the adjacent `evidencegate/` folder.
The manuscript is not published here while it is under review.

## Contents

| Path | Content |
|---|---|
| `results/` | Cases and labels (`cases.json`), 273 decisions (`decisions.csv`), 910 rule outcomes (`rule_outcomes.csv`), metrics, timing observations, environment and source hashes (`environment.json`), unit test results (31 tests, version 0.1.0), browser checks (10), residual controls |
| `scripts/run_evaluation.py` | Regenerates the decisions, rule outcomes, metrics and timing |
| `scripts/test_dashboard.py` | Browser checks of the dashboard (Playwright and Chromium) |
| `scripts/verify_results.py` | Checks that the saved results, tests and source hashes agree |
| `scripts/make_figures.py` | Draws summary figures from the saved results into `figures/` |
| `requirements-research.txt` | Python packages for the scripts |

All inputs are synthetic. No malware, real pipelines or personal data are included.

## Reproduce

Python 3.10 or newer. From this folder:

```bash
python -m pip install -r requirements-research.txt
(cd ../evidencegate && python -m unittest discover -s tests)   # 31 tests
python scripts/run_evaluation.py
python scripts/verify_results.py
```

Decisions and rule outcomes are deterministic because the policy assessment time is fixed at
09:00 UTC on 25 October 2026; latency values vary between machines. For the browser checks, install
Playwright and Chromium and adjust the Chromium path in `scripts/test_dashboard.py`.

## Licences

Code: Apache License 2.0. Data and documents: CC BY 4.0.
