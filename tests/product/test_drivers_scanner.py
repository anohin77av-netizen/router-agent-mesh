import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from agent_mesh.drivers.scanner import extract_cli_flags, scan_drivers


class _FakeRegistry:
    def __init__(self, root):
        self.root = root
        self.staged = None
        self.last = None
        self.manifest = {
            "cli_profiles": {
                "demo": {
                    "command": "tool",
                    "version": "1.0.0",
                    "version_args": ["--version"],
                    "help_args": ["--help"],
                    "subcommand_help_args": [["run", "--help"]],
                    "required_flags": ["--help", "--dry-run"],
                    "optional_flags": ["--verbose"],
                }
            },
            "acp_protocol": {
                "supported_protocol_versions": [1],
                "agents": {"demo": {"required_capabilities": ["list"]}},
            },
            "a2a_protocol": {"supported_protocol_versions": ["1.0"], "required_interfaces": ["JSONRPC"]},
        }

    def load_effective(self):
        return self.manifest

    def save_staged(self, delta):
        self.staged = delta
        path = self.root / "staged.json"
        path.write_text(json.dumps(delta), encoding="utf-8")
        return path

    def save_last_scan(self, report):
        self.last = json.loads(json.dumps(report))


class ScannerTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.registry = _FakeRegistry(self.root)
        self.outputs = {
            ("--version",): (0, "demo v 1.0.0", ""),
            ("--help",): (0, "--help --verbose", ""),
            ("run", "--help"): (0, "", "--dry-run"),
        }
        self.acp = Mock(
            return_value={
                "protocolVersion": 1,
                "agentCapabilities": {"sessionCapabilities": {"list": {}}},
                "token": "private-value",
            }
        )
        self.card = Mock(
            return_value={
                "protocolVersion": "1.0",
                "supportedInterfaces": [{"protocolBinding": "JSONRPC", "url": "private-value"}],
            }
        )

    def run_command(self, argv, timeout):
        self.assertEqual(timeout, 10)
        if argv[0] == "absent":
            raise FileNotFoundError
        if argv[0] == "broken" and argv[1] == "run":
            return 0, "--extra --token=private-value", ""
        return self.outputs[tuple(argv[1:])]

    def scan(self, **kwargs):
        report = scan_drivers(
            self.registry,
            workspace=self.root,
            state_dir=self.root,
            gateway_url="http://gateway/",
            command_runner=self.run_command,
            acp_prober=self.acp,
            a2a_prober=self.card,
            **kwargs,
        )
        self.assertEqual(self.registry.last, report)
        self.assertNotIn("private-value", json.dumps(report))
        return report

    def test_extract_cli_flags(self):
        self.assertEqual(
            extract_cli_flags("-h, --help [--dry-run=1] -- --help ---bad"), ["--dry-run", "--help"]
        )

    def test_compatible(self):
        self.registry.manifest["cli_profiles"]["absent"] = {}
        report = self.scan()
        self.assertEqual(
            set(report),
            {
                "scanned_at",
                "classification",
                "cli",
                "acp",
                "a2a",
                "staged_path",
                "golden_capture_path",
                "breaking_items",
                "new_feature_items",
            },
        )
        self.assertEqual(report["classification"], "compatible")
        self.assertEqual(report["cli"]["absent"]["classification"], "missing")
        self.assertEqual(report["cli"]["demo"]["classification"], "compatible")
        self.assertIsNone(report["staged_path"])
        self.assertIsNone(report["golden_capture_path"])
        self.acp.assert_called_once()
        self.card.assert_called_once_with("http://gateway/.well-known/agent-card.json")

    def test_new_features(self):
        self.outputs[("--version",)] = (0, "tool 1.2.3-beta.1", "")
        self.outputs[("--help",)] = (0, "--help --new", "")
        report = self.scan()
        self.assertEqual(report["classification"], "new_features")
        self.assertEqual(report["new_feature_items"], ["cli:demo"])
        self.assertEqual(
            json.loads(Path(report["staged_path"]).read_text()),
            {"cli_profiles": {"demo": {"version": "1.2.3-beta.1", "optional_flags": ["--new", "--verbose"]}}},
        )

    def test_mixed_breaking_capture(self):
        profiles = self.registry.manifest["cli_profiles"]
        profiles["bad"] = dict(profiles["demo"], command="broken")
        self.outputs[("--version",)] = (0, "2.0.0", "")
        report = self.scan()
        self.assertEqual(report["classification"], "breaking")
        self.assertEqual(report["breaking_items"], ["cli:bad"])
        self.assertEqual(report["cli"]["bad"]["missing_required_flags"], ["--dry-run"])
        self.assertEqual(self.registry.staged, {"cli_profiles": {"demo": {"version": "2.0.0"}}})
        path = Path(report["golden_capture_path"])
        self.assertEqual(path.name, "golden_capture.json")
        self.assertEqual(path.parent.parent, self.root / "driver_updates")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), report)

    def test_failed_commands_and_protocols(self):
        self.outputs[("--help",)] = (1, "--help", "private-value")
        self.acp.return_value = {"protocol_version": 2, "sessionCapabilities": {}}
        self.card.return_value["supportedInterfaces"] = []
        report = self.scan()
        self.assertEqual(report["breaking_items"], ["cli:demo", "acp:demo", "a2a"])
        self.assertIsNone(self.registry.staged)

    def test_probes_disabled(self):
        self.outputs[("--version",)] = (0, "3.0.0", "")
        report = self.scan(
            probe_acp=False, probe_a2a=False, propose=False, save_golden=True, golden_dir=self.root
        )
        self.assertEqual(report["golden_capture_path"], str(self.root / "golden_capture.json"))
        self.assertIsNone(self.registry.staged)
        self.acp.assert_not_called()
        self.card.assert_not_called()

    def test_acp_load_session_and_missing_adapter(self):
        self.registry.manifest["acp_protocol"]["agents"] = {
            "agy_acp": {"required_capabilities": ["load", "resume"]},
            "missing_acp": {"required_capabilities": ["load", "resume"]},
        }

        def _acp(agent_name, _cfg, _ws, _st):
            if agent_name == "missing_acp":
                raise FileNotFoundError("missing adapter")
            return {
                "protocolVersion": 1,
                "agentCapabilities": {
                    "loadSession": True,
                    "sessionCapabilities": {"resume": {}},
                },
            }

        report = scan_drivers(
            self.registry,
            workspace=self.root,
            state_dir=self.root,
            command_runner=self.run_command,
            acp_prober=_acp,
            probe_a2a=False,
        )
        self.assertEqual(report["classification"], "compatible")
        self.assertEqual(report["acp"]["agy_acp"]["classification"], "compatible")
        self.assertEqual(report["acp"]["missing_acp"]["classification"], "missing")
        self.assertEqual(report["breaking_items"], [])

    def _real_registry(self) -> tuple[Path, object]:
        from agent_mesh.drivers.registry import DriverManifestRegistry

        base_path = self.root / "base_manifest.json"
        base_path.write_text(
            json.dumps({
                "schema_version": 1,
                "cli_profiles": {
                    "demo": {
                        "id": "demo",
                        "executable": "demo",
                        "version_args": ["--version"],
                        "help_args": ["--help"],
                        "subcommand_help_args": [],
                        "tested_version": "1.0.0",
                        "required_flags": ["--help"],
                        "optional_flags": [],
                        "read_only_flags": [],
                        "write_flags": [],
                        "trace_format": "demo_json",
                        "default_model": None,
                        "acp_args": [],
                    }
                },
                "acp_protocol": {
                    "supported_protocol_versions": [1],
                    "known_session_capabilities": ["resume"],
                    "agents": {
                        "demo_acp": {
                            "cli_id": "demo",
                            "required_capabilities": ["load", "resume"],
                        }
                    },
                },
                "a2a_protocol": {
                    "supported_versions": ["0.3", "1.0"],
                    "methods_by_version": {
                        "0.3": ["message/send", "tasks/get", "tasks/cancel"],
                        "1.0": ["SendMessage", "GetTask", "CancelTask"],
                    },
                },
            }),
            encoding="utf-8",
        )
        state_dir = self.root / "state"
        return state_dir, DriverManifestRegistry(state_dir=state_dir, base_manifest_path=base_path)

    def _brand_new_acp_prober(self, _n, _c, _w, _s):
        return {
            "protocolVersion": 1,
            "agentCapabilities": {"loadSession": True, "sessionCapabilities": {"resume": {}, "brandNew": {}}},
        }

    def test_scan_stages_acp_known_capabilities(self):
        state_dir, registry = self._real_registry()

        def runner(argv, _timeout):
            return (0, "1.0.0", "") if argv[1] == "--version" else (0, "--help --extra", "")

        report = scan_drivers(
            registry,
            workspace=self.root,
            state_dir=state_dir,
            command_runner=runner,
            acp_prober=self._brand_new_acp_prober,
            probe_a2a=False,
        )
        self.assertIn("acp:demo_acp", report["new_feature_items"])
        staged = json.loads(Path(report["staged_path"]).read_text(encoding="utf-8"))
        self.assertEqual(
            staged["acp_protocol"]["agents"]["demo_acp"]["known_session_capabilities"],
            ["brandNew", "load", "resume"],
        )

        registry.apply_staged_atomic()
        second = scan_drivers(
            registry,
            workspace=self.root,
            state_dir=state_dir,
            command_runner=runner,
            acp_prober=self._brand_new_acp_prober,
            probe_a2a=False,
        )
        self.assertEqual(second["acp"]["demo_acp"]["classification"], "compatible")
        self.assertEqual(second["classification"], "compatible")

    def test_scan_acp_only_updates_stage_without_cli_profiles(self):
        from agent_mesh.drivers.applier import apply_staged_drivers

        state_dir, registry = self._real_registry()

        def runner(argv, _timeout):
            return (0, "1.0.0", "") if argv[1] == "--version" else (0, "--help", "")

        report = scan_drivers(
            registry,
            workspace=self.root,
            state_dir=state_dir,
            command_runner=runner,
            acp_prober=self._brand_new_acp_prober,
            probe_a2a=False,
        )
        staged = json.loads(Path(report["staged_path"]).read_text(encoding="utf-8"))
        self.assertNotIn("cli_profiles", staged)
        self.assertIn("acp_protocol", staged)

        res = apply_staged_drivers(
            registry,
            workspace=self.root,
            state_dir=state_dir,
            reload_http=False,
            command_runner=runner,
        )
        self.assertTrue(res["applied"])
        self.assertTrue(res["verification"]["ok"])

    def test_scan_breaking_acp_does_not_stage_capabilities(self):
        state_dir, registry = self._real_registry()

        def runner(argv, _timeout):
            return (0, "1.0.0", "") if argv[1] == "--version" else (0, "--help", "")

        def breaking_prober(_n, _c, _w, _s):
            return {
                "protocolVersion": 2,
                "agentCapabilities": {"sessionCapabilities": {"resume": {}, "v2Experimental": {}}},
            }

        report = scan_drivers(
            registry,
            workspace=self.root,
            state_dir=state_dir,
            command_runner=runner,
            acp_prober=breaking_prober,
            probe_a2a=False,
        )
        self.assertEqual(report["classification"], "breaking")
        self.assertIn("acp:demo_acp", report["breaking_items"])
        self.assertIsNone(report["staged_path"])
        self.assertFalse(registry.staged_path.exists())
