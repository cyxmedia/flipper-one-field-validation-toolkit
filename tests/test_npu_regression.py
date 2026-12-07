# SPDX-License-Identifier: MIT
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import f1_npu_regression as regression
from f1_npu_flow_triage import InputError, verify_report_dict


class QuantizedComparisonTests(unittest.TestCase):
    def test_signed_and_unsigned_extremes(self):
        for reference, candidate in ((-128, 127), (0, 255)):
            with self.subTest(reference=reference):
                comparison = regression.TensorComparison()
                comparison.add([reference], [candidate], tolerance=1)
                self.assertEqual(comparison.max_error_lsb, 255)
                self.assertEqual(comparison.elements_outside_tolerance, 1)

    def test_unequal_output_lengths_are_rejected(self):
        with self.assertRaises(InputError):
            regression.TensorComparison().add([0], [0, 1], tolerance=1)

    def test_fixture_reproducibility(self):
        tensor = regression.TensorSpec(0, "input", (1, 2, 2, 3), "uint8", 0.1, 128)
        first = regression.input_bytes(tensor, 20261207, 0, 0)
        self.assertEqual(first, regression.input_bytes(tensor, 20261207, 0, 0))
        self.assertNotEqual(first, regression.input_bytes(tensor, 20261207, 1, 0))
        self.assertEqual(len(first), 12)
        self.assertEqual(hashlib.sha256(first).hexdigest(),
                         "024ed81f913618c806cd1fa1ee1d069f06a2fdc3d0cc9277930ed03d5906efa8")

    def test_repeat_order_and_differences(self):
        order = []
        output = regression.TensorSpec(0, "output", (1,), "uint8", 0.1, 0)

        def runner(label, value):
            def invoke(inputs):
                order.append((label, inputs))
                tensor = SimpleNamespace(shape=(1,), dtype=SimpleNamespace(name="uint8"),
                                         ravel=lambda: [value])
                return 1000000, [tensor]
            return SimpleNamespace(outputs=[output], invoke=invoke)

        args = SimpleNamespace(runs=2, tolerance_lsb=1)
        result = regression.measure(runner("cpu", 20), runner("teflon", 22), ["same"], args)
        self.assertEqual(order, [("cpu", "same"), ("teflon", "same"),
                                 ("teflon", "same"), ("cpu", "same")])
        self.assertEqual(result["correctness"]["status"], "mismatch")
        self.assertEqual(result["correctness"]["outputs"][0]["elements_outside_tolerance"], 2)
        self.assertEqual(result["timing"]["teflon_rocket"]["median_ms"], 1.0)


class DelegateEvidenceTests(unittest.TestCase):
    def test_missing_partitions_or_new_rocket_device_is_inconclusive(self):
        for partitions, before, now in ((0, [], ["261:0"]), (1, [], []), (1, ["261:0"], ["261:0"])):
            with self.subTest(partitions=partitions, before=before, now=now):
                delegate = SimpleNamespace(delegate_partitions=lambda: partitions)
                with patch.object(regression, "rocket_devices", return_value=now), self.assertRaises(InputError):
                    regression.delegate_evidence(delegate, before, Path("libteflon.so"), "example", "mesa")

    def test_observed_delegate_keeps_full_coverage_unknown(self):
        delegate = SimpleNamespace(delegate_partitions=lambda: 1)
        with patch.object(regression, "rocket_devices", return_value=["261:0"]):
            observed = regression.delegate_evidence(delegate, [], Path("libteflon.so"), "example", "mesa")
        self.assertEqual(observed["delegate_partitions"], 1)
        self.assertEqual(observed["full_graph_coverage"], "unknown")


class ReportTests(unittest.TestCase):
    def test_demo_status_exit_and_report_integrity(self):
        with tempfile.TemporaryDirectory() as workdir:
            path = Path(workdir) / "report.json"
            for demo, code, verdict in (("match", 0, "PASS"), ("mismatch", 1, "FAIL")):
                with self.subTest(demo=demo), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(regression.main(["--demo", demo, "--out", str(path)]), code)
                    report = json.loads(path.read_text())
                    self.assertEqual(report["verdict"], verdict)
                    self.assertEqual(report["chain"][1]["payload"]["evidence_scope"], "synthetic_demo")
                    self.assertIsNone(report["chain"][1]["payload"]["timing"])
                    self.assertEqual(verify_report_dict(report), [])


if __name__ == "__main__":
    unittest.main()
