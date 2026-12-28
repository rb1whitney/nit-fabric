import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nit_fabric import main as cli


class TestScanExitCode(unittest.TestCase):
    def exit_code(self, mode, status):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def fake_run(cmd, check):
                if "discover.py" in cmd[1]:
                    (root / "out" / "context.json").write_text(json.dumps({"compliance_status": status}))

            with patch.object(cli, "__file__", str(root / "src" / "nit_fabric" / "main.py")), \
                    patch.object(cli.subprocess, "run", side_effect=fake_run), \
                    patch.object(cli.PreFlightChecker, "run_all", return_value=True), \
                    patch.object(sys, "argv", ["nit-fabric", "scan", "--mode", mode]):
                try:
                    cli.main()
                except SystemExit as exc:
                    return exc.code
                return 0

    def test_only_compliant_succeeds(self):
        for mode in ("cli", "k3s"):
            self.assertEqual(self.exit_code(mode, "COMPLIANT"), 0)
            self.assertEqual(self.exit_code(mode, "NON_COMPLIANT"), 2)
            self.assertEqual(self.exit_code(mode, "UNVERIFIED"), 2)

    def test_mock_data_never_fails_a_pipeline(self):
        self.assertEqual(self.exit_code("mock", "NON_COMPLIANT"), 0)


if __name__ == "__main__":
    unittest.main()
