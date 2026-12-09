# Changelog

## 1.0.0 — release candidate
- Align Compose, example environment and dashboard BR-004 default with the evaluated v0.5.1 configuration.
- Align API and frontend version metadata; preserve model artifacts, thresholds and detector algorithms.
- Document installation, optional alert persistence, experimental results and limitations.
- Remove API-token login and middleware for the single-user local deployment. Keep loopback-only published ports, database credentials and real-time session checks. N05 API authentication is no longer satisfied.
- Retain benchmark reports and reproducible validation scripts. Final tag pending regression and clean-install checks.

## 0.5.1
- Private local API token, dashboard login, collector and benchmark authentication; fail closed.
- Authenticated HTTP N01 replay passed; reported 233 distinct automated tests passed.

## 0.5.0
- Development configuration: Extended host and network models, selected thresholds on IoT-23 Capture 20/34; original baseline retained.
- Optional alert saving in batch, consistent with real-time.
- Synthetic and independent Capture 8 evaluation; host recall limitation documented.

## 0.4.0
- Refactoring history: see `CHANGELOG_REFACTOR.md`.
