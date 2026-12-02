import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import ghostsec
from ai_core.tools import ToolContext, ToolError
from ghostsec_engine.registry import build_full_registry
from ghostsec_engine.tools import run_strix


class StrixIntegrationTests(unittest.TestCase):
    def test_run_strix_executes_allowlisted_command_without_shell(self):
        completed = SimpleNamespace(returncode=0, stdout="Strix scan complete", stderr="")
        with patch("ghostsec_engine.tools.subprocess.run", return_value=completed) as mock_run:
            output = run_strix(
                "https://example.com",
                scan_mode="quick",
                instruction="Check auth headers",
            )

        self.assertEqual(output, "Strix scan complete")
        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        self.assertEqual(
            args[0],
            [
                "strix",
                "-n",
                "--target",
                "https://example.com",
                "--scan-mode",
                "quick",
                "--instruction",
                "Check auth headers",
            ],
        )
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["timeout"], 1800)

    def test_run_strix_accepts_exit_code_2_for_findings(self):
        completed = SimpleNamespace(returncode=2, stdout="Findings reported", stderr="")
        with patch("ghostsec_engine.tools.subprocess.run", return_value=completed):
            output = run_strix("https://example.com")
        self.assertEqual(output, "Findings reported")

    def test_run_strix_rejects_invalid_arguments(self):
        with self.assertRaises(ValueError):
            run_strix("")
        with self.assertRaises(ValueError):
            run_strix("--malicious-flag")
        with self.assertRaises(ValueError):
            run_strix("example.com", scan_mode="--bad")
        with self.assertRaises(ValueError):
            run_strix("example.com", instruction="bad\x00instruction")

    def test_registry_registers_strix_scan_with_confirmation_and_scope(self):
        registry = build_full_registry(
            port_scanner=lambda *args: [],
            subdomain_finder=lambda *args: [],
        )
        tool_names = {tool["name"] for tool in registry.describe()}
        self.assertIn("strix_scan", tool_names)

        with self.assertRaises(ToolError):
            registry.validate(
                "strix_scan",
                {"target": "example.com"},
                ToolContext(authorized_targets=("example.com",), user_confirmed=False),
            )

        with self.assertRaises(ToolError):
            registry.validate(
                "strix_scan",
                {"target": "other.com"},
                ToolContext(authorized_targets=("example.com",), user_confirmed=True),
            )

        spec = registry.validate(
            "strix_scan",
            {"target": "example.com"},
            ToolContext(authorized_targets=("example.com",), user_confirmed=True),
        )
        self.assertEqual(spec.name, "strix_scan")

    def test_cli_strix_requires_confirmation_and_runs_with_yes_flag(self):
        with (
            patch.object(
                sys,
                "argv",
                ["ghostsec.py", "strix", "https://example.com", "--scan-mode", "quick", "-y"],
            ),
            patch("ghostsec.print_banner"),
            patch("ghostsec.run_strix", return_value="ok") as mock_strix,
        ):
            ghostsec.main()

        mock_strix.assert_called_once_with(
            "https://example.com",
            scan_mode="quick",
            instruction=None,
            timeout=1800,
            stream=True,
        )

        with (
            patch.object(sys, "argv", ["ghostsec.py", "strix", "https://example.com"]),
            patch("ghostsec.print_banner"),
            patch("builtins.input", return_value="n"),
        ):
            with self.assertRaises(SystemExit) as ctx:
                ghostsec.main()
            self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
