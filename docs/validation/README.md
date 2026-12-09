# Validation dossier — Log Analyzer

## Scope and evidence

The reports in `reports/` include v0.5.0/v0.5.1 experiments and authenticated release-candidate batch measurements (`batch_final.json`, `batch_locked.json`). They are historical evidence, not fresh measurements of the token-free release candidate. No raw private capture or API credential is included. Record hardware details and the tested dependency lockfiles.

| Requirement | Evidence | Result / boundary |
| --- | --- | --- |
| N01 | `benchmark_n01_http_v051.json` | PASS: 50 events/s for 600 s; 30,000 processed, zero lost; 20/20 alerts within 5 s of nominal window closure; max 1.817 s, equivalent batch alert keys. Authenticated HTTP proxy; not physical capture, rendering or DB latency. |
| N02 | `benchmark_n02_v050.json`, `benchmark_batch_http_v050.json` | PASS before authentication: 10,000 rows, 5 runs; Analysis Layer median 0.468484 s, HTTP median 1.124106 s, max 2.593575 s. No persistence or rendering. `batch_locked.json`: 5/5 pass, median 1.151 s, max 3.144 s with authentication; repeat after removal. |
| N03 | `benchmark_n03_v050.json` | PASS: experimental GZIP adapter, 10,041 events, 14 hybrid alerts; byte-identical input, summary, alerts and ML statistics; no Analysis Layer change. Not registered as a supported API format; different schema not tested. |
| N04 | `benchmark_batch_http_v050.json` | PASS before authentication: 9,500 valid and 500 malformed rows, processing completes; also passed in `batch_locked.json`. Repeat after removal. |
| N05 | `batch_locked.json`, Compose configuration, manual persistence check reported by group | PARTIAL: previous authenticated batch benchmark left history unchanged; restart persistence reported. Published ports remain loopback-only, but API authentication has been removed by design. Local clients can access and modify history. Original protected-endpoint criterion is not met. Verify exact selected records and absence of automatic saves on the final revision. |
| N06 | Manual usability test reported passed by group | Criterion >=4/5 identify origin without assistance. Actual participant count of successes, times and anonymous observations not provided; record actual results before submission. |

Regression tests reported on v0.5.1: 215 backend + 12 Windows collector + 6 frontend = 233. Preserve the actual test console log if available. Backend tests run with `LOG_ANALYZER_V3_CONFIG=baseline` for historical fixtures; real-time HTTP report verifies the development configuration.

## Detection experiments

Training sessions and split: `backend/training/dataset_manifest_v2.json`. Models remain in `backend/models/`. Original calibration and development selection are separate. Capture 20 and 34 were used for threshold selection and are **development**, not independent tests. Threshold sweep maximizes mean per-capture F1 subject to FPR <= 5% on each development capture; the original sweep script is retained in `backend/validation/sweep_v3_thresholds.py` (expects converted datasets in `/tmp/iot20_v3` and `/tmp/iot34_v3`). Both Extended profiles are selected; score threshold network 0.012228052807477297, host-outbound 0.0791135902386716. BR-004 enabled. Keep the model/config bytes unchanged to preserve identities.

| Dataset (hybrid union) | Network F1 | Host-outbound F1 | Role |
| --- | ---: | ---: | --- |
| Synthetic fixture | 85.71% | 100% | Constructed scenario; not real attack ground truth |
| IoT-23 Capture 20 | 75.00% | 33.33% | Development sweep |
| IoT-23 Capture 34 | 81.26% | 43.43% | Development sweep |
| IoT-23 Capture 8-1 | 70.57% | 0.00% | Held out from threshold selection |

Capture 8: network TP=748, FP=0, FN=624, TN=66; host-outbound across all local hosts TP=0, FP=0, FN=1372, TN=68. Positive 60-second window if any included flow is malicious. Zero FPR does not imply reliable detection: host recall was zero; network recall 54.52%. Capture 8 metrics were reconstructed from exported alert keys and label sidecar, without original conn.log for per-flow alignment or scores for unflagged windows. No ROC-AUC for Capture 8. Full provenance, scope and limitations are in `iot8_v050_evaluation.json`. The synthetic fixture cannot establish accuracy on real attacks.

`iot20_comparison.json` and `iot34_comparison.json` preserve native-model comparisons; `iot*_v3_evaluation.json` preserve original calibration experiments; `v3_threshold_sweep.json` contains the development-only optimization. The historical `excluded_data_manifest.json` lists data external to the review bundle. Public IoT-23 inputs can be retrieved from the [official dataset page](https://www.stratosphereips.org/datasets-iot23); original private training sessions must be retained separately by authorized group members. Do not claim independent retraining without them.

## Reproduction on Windows

Use `.env` configured with `LOG_ANALYZER_ML_MODE=v3`, `LOG_ANALYZER_V3_CONFIG=development`, `LOG_ANALYZER_BR004=1` and private database credentials. Start Docker Compose. Stop active real-time sessions before benchmarking.

```powershell
python collector/benchmark_realtime_http.py --input validation_fixtures/test_conn.log --subnet 192.0.2.0/24 --duration-seconds 600 --via-frontend --output validation_results/n01_final.json
python collector/benchmark_batch_http.py --output validation_results/batch_final.json

docker compose exec backend python -c "import tests; from validation.benchmark_n02 import main; main()" --input /validation_fixtures/test_conn.log --subnet 192.0.2.0/24 --records 10000 --runs 5 --warmups 1 --model-dir /app/models --output /tmp/n02_final.json
docker compose exec backend python -c "import tests; from validation.benchmark_n03 import main; main()" --output /tmp/n03_final.json
```

The batch HTTP script additionally verifies that reading and analyzing does not change the existing history; it does not save or delete anything. Avoid concurrent changes during the test. For selective persistence use the UI with synthetic logs and an isolated test database or verify new IDs against the existing history. Do not reset the ordinary database to run validation.

## Release checklist

- Record exact dependency versions and Docker/Zeek version used for final testing. Use the tested Python and npm lockfiles; repeat builds and tests. Base Docker images and system packages are not fully pinned.
- Preserve actual N06 observations anonymously and document actual pass count.
- Recheck the remaining 229 tests (expected 211 backend, 12 Windows collector, 6 frontend), local batch and real-time benchmarks, selective storage, and manual Windows live capture on the final revision. Preserve test reports with version, environment and measurement boundary.
- Review `git status`, ensure `.env` and private captures are excluded, then tag only after final tests pass. Never publish credentials or private raw logs.
