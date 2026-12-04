"""Tests that multi-session v2 training honors separate sessions and holdouts."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from backend.training.train_multisession import (
    collect_training_features, eligible_window, load_manifest, run_training
)


def w(scope, direction):
    return {
        "analysis_scope": scope,
        "traffic_direction": direction,
        "connection_count": 5,
        "dst_port_observed_count": 5,
        "unique_dst_ips": 2,
        "unique_dst_ports": 2,
        "max_unique_ports_single_dst_ip": 1,
    }


class MultiSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest_path = self.root / "manifest.json"
        self.sessions = []
        for name, role in [("a", "train"), ("b", "train"), ("c", "calibration"), ("d", "test")]:
            (self.root / f"{name}.log").write_text("{}\n", encoding="utf-8")
            self.sessions.append({"id": name, "role": role, "path": f"{name}.log", "subnets": ["192.168.1.0/24"]})
        self._write()

    def _write(self):
        self.manifest_path.write_text(json.dumps({"sessions": self.sessions}), encoding="utf-8")

    def test_manifest_has_train_calibration_test_and_valid_cidrs(self):
        result = load_manifest(self.manifest_path, self.root)
        self.assertEqual(len(result), 4)
        self.assertEqual(result[2]["role"], "calibration")

    def test_duplicate_dataset_across_roles_is_rejected(self):
        self.sessions[2]["path"] = "a.log"
        self._write()
        with self.assertRaises(ValueError):
            load_manifest(self.manifest_path, self.root)

    def test_missing_cidr_prefix_is_rejected(self):
        self.sessions[0]["subnets"] = ["192.168.1.2"]
        self._write()
        with self.assertRaises(ValueError):
            load_manifest(self.manifest_path, self.root)

    def test_incomplete_ports_are_excluded(self):
        good = w("network", "both")
        bad = dict(good, dst_port_observed_count=4)
        self.assertTrue(eligible_window(good))
        self.assertFalse(eligible_window(bad))

    def test_collect_features_never_reads_holdout_and_separates_sessions(self):
        sessions = load_manifest(self.manifest_path, self.root)
        parse_fn = Mock(return_value=([{"timestamp": "2026-12-01T10:00:00+00:00"}], []))
        extract_fn = Mock(return_value=(
            [w("network", "both") for _ in range(18)],
            [w("host", "outbound") for _ in range(20)] + [w("host", "inbound")],
        ))
        windows, reports = collect_training_features(sessions, parse_fn, extract_fn)
        self.assertEqual(parse_fn.call_count, 2)
        self.assertEqual(extract_fn.call_count, 2)
        self.assertEqual(len(windows["host-outbound"]), 40)
        self.assertEqual(len(windows["network"]), 36)
        self.assertEqual(sum(r["used_for_training"] for r in reports), 2)

    def test_dry_run_does_not_fit_or_write_models(self):
        p = Mock(return_value=([{"event": 1}], []))
        e = Mock(return_value=(
            [w("network", "both") for _ in range(18)],
            [w("host", "outbound") for _ in range(20)],
        ))
        trainer, saver = Mock(), Mock()
        result = run_training(self.manifest_path, self.root / "models", self.root / "dry.json", self.root,
                              dry_run=True, parse_fn=p, extract_fn=e, train_fn=trainer, save_fn=saver)
        self.assertEqual(result["profiles"]["network"]["eligible_training_windows"], 36)
        trainer.assert_not_called()
        saver.assert_not_called()

    def test_trains_separate_models_and_preserves_scopes(self):
        p = Mock(return_value=([{"event": 1}], []))
        e = Mock(return_value=(
            [w("network", "both") for _ in range(18)],
            [w("host", "outbound") for _ in range(20)],
        ))
        trainer = Mock(side_effect=lambda rows: ({"training_samples": len(rows)}, []))
        saved = {}
        def save(bundle, path):
            saved[Path(path).name] = dict(bundle)
            Path(path).touch()
        run_training(self.manifest_path, self.root / "models", self.root / "report.json", self.root,
                     parse_fn=p, extract_fn=e, train_fn=trainer, save_fn=save)
        self.assertEqual(trainer.call_count, 2)
        self.assertEqual(saved["host_outbound_iforest_v2.joblib"]["analysis_scope"], "host-outbound")
        self.assertEqual(saved["network_iforest_v2.joblib"]["analysis_scope"], "network")
        self.assertEqual(saved["network_iforest_v2.joblib"]["training_sessions"], ["a", "b"])

    def test_existing_v2_files_are_never_overwritten(self):
        models = self.root / "models"
        models.mkdir()
        (models / "network_iforest_v2.joblib").write_text("protected", encoding="utf-8")
        p = Mock(return_value=([{"event": 1}], []))
        e = Mock(return_value=(
            [w("network", "both") for _ in range(18)],
            [w("host", "outbound") for _ in range(20)],
        ))
        with self.assertRaises(FileExistsError):
            run_training(self.manifest_path, models, self.root / "report.json", self.root,
                         parse_fn=p, extract_fn=e, train_fn=Mock(), save_fn=Mock())
        self.assertEqual((models / "network_iforest_v2.joblib").read_text(), "protected")


if __name__ == "__main__":
    unittest.main()
