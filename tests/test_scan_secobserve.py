"""Exercise the uploader over HTTP without changing a real SecObserve instance."""

from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scan_secobserve.py"
SPEC = importlib.util.spec_from_file_location("scan_secobserve", SCRIPT)
scanner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scanner)
FALCO_EXPORT = SCRIPT.parents[1] / "reports" / "falco-1nAgR5at" / "falco-alerts.jsonl"
KUBESCAPE_EXPORT = SCRIPT.parents[1] / "reports" / "static-LkOepYGv" / "kubescape-nsa.json"


class UploadTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.requests = []
        self.status = 200
        self.headers = {}
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                mime = BytesParser(policy=policy.default).parsebytes(
                    f'Content-Type: {self.headers["Content-Type"]}\r\n\r\n'.encode() + body
                )
                parts = {part.get_param("name", header="content-disposition"): part
                         for part in mime.iter_parts()}
                test.requests.append((self.path, self.headers["Authorization"], parts))
                self.send_response(test.status)
                self.send_header("Content-Type", "application/json")
                for name, value in test.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                if test.status == 200:
                    self.wfile.write(b'{"observations_new": 0, "observations_updated": 0, "observations_resolved": 0}')
                else:
                    self.wfile.write(b'{"detail": "Product does not exist"}')

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        for variant in ("vuln", "safe"):
            for tool in ("sbom", "grype"):
                document = {"bomFormat": "CycloneDX", "specVersion": "1.6",
                            "components": [{"type": "library", "name": "stdlib", "version": "go1.27.5"}]}
                # A successful scan without findings must still be imported.
                if tool == "grype":
                    document["vulnerabilities"] = []
                (self.directory / f"{tool}-{variant}.cdx.json").write_text(json.dumps(document))
        (self.directory / "scan-complete.json").write_text("{}")

    def invoke(self, *args, env=None):
        environment = dict(os.environ, SO_API_TOKEN="test-secret-token")
        environment.update(env or {})
        return subprocess.run([sys.executable, str(SCRIPT), *args, "--api-url", self.url],
                              capture_output=True, text=True, encoding="utf-8", env=environment, timeout=10)

    def add_falco(self, events=None):
        event = json.loads(FALCO_EXPORT.read_text(encoding="utf-8"))
        source = self.directory / "events.jsonl"
        source.write_text("\n".join(json.dumps(item) for item in (events or [event])), encoding="utf-8")
        scanner.prepare_falco(self.directory, source)
        return event

    def test_trivy_and_falco_uploads_and_repeat_identity(self):
        for variant in ("vuln", "safe"):
            data = json.loads((self.directory / f"grype-{variant}.cdx.json").read_text())
            (self.directory / f"trivy-{variant}.cdx.json").write_text(json.dumps(data))
        event = self.add_falco()
        for _ in range(2):
            result = self.invoke("--upload-only", str(self.directory))
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.requests), 14)
        first = self.requests[:7]
        self.assertEqual([item[2]["file"].get_filename() for item in first],
                         [item[2]["file"].get_filename() for item in self.requests[7:]])
        for index, variant in ((2, "vuln"), (5, "safe")):
            path, _, parts = first[index]
            self.assertEqual(path, "/api/import/file_upload_observations_by_name/")
            self.assertEqual(parts["file"].get_filename(), f"trivy-{variant}.cdx.json")
            self.assertEqual(parts["product_name"].get_content().strip(), f"FileBox-{variant}")
        _, _, parts = first[6]
        self.assertEqual(parts["product_name"].get_content().strip(), "FileBox-runtime")
        self.assertEqual(parts["service"].get_content().strip(), "falco")
        report = json.loads(parts["file"].get_payload(decode=True))
        run = report["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Falco runtime adapter")
        self.assertEqual(run["results"][0]["properties"]["falco_event"], event)
        self.assertEqual(run["results"][0]["level"], "note")
        self.assertEqual(len(list(self.directory.glob("import-*.json"))), 7)

    def test_kubescape_upload_to_config_product(self):
        scanner.prepare_kubescape(self.directory, KUBESCAPE_EXPORT)
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.requests), 5)
        path, _, parts = self.requests[-1]
        self.assertEqual(path, "/api/import/file_upload_observations_by_name/")
        self.assertEqual(parts["product_name"].get_content().strip(), "FileBox-config")
        self.assertEqual(parts["service"].get_content().strip(), "kubescape")
        self.assertEqual(parts["file"].get_filename(), "kubescape.sarif")
        report = json.loads(parts["file"].get_payload(decode=True))
        run = report["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Kubescape config adapter")
        rule_ids = {item["ruleId"] for item in run["results"]}
        self.assertIn("KS-C-0270", rule_ids)
        self.assertIn("KS-C-0271", rule_ids)
        self.assertTrue((self.directory / "import-kubescape.json").is_file())

    def test_falco_event_files_keep_history_and_collapse_identical_events(self):
        first = json.loads(FALCO_EXPORT.read_text(encoding="utf-8"))
        second = dict(first, time="2026-12-17T10:00:00Z")
        self.add_falco([first, first, second])
        paths = sorted((self.directory / "falco-events").glob("*.sarif"))
        self.assertEqual(len(paths), 2)
        titles = [json.loads(path.read_text(encoding="utf-8"))["runs"][0]["tool"]["driver"]["rules"][0]["name"]
                  for path in paths]
        self.assertNotEqual(titles[0], titles[1])
        result = self.invoke("--upload-only", str(self.directory), "--falco-product", "Custom-runtime")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([item[2]["product_name"].get_content().strip() for item in self.requests[-2:]],
                         ["Custom-runtime", "Custom-runtime"])

    def test_invalid_trivy_is_rejected_before_any_import(self):
        (self.directory / "trivy-safe.cdx.json").write_text("[]")
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.requests, [])

    def test_missing_manifest_report_is_rejected_before_any_import(self):
        (self.directory / "scan-complete.json").write_text(json.dumps({"files": ["trivy-safe.cdx.json"]}))
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.requests, [])

    def test_invalid_falco_is_rejected_before_any_import(self):
        event_dir = self.directory / "falco-events"
        event_dir.mkdir()
        (event_dir / "falco-broken.sarif").write_text("{}")
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.requests, [])

    def test_uploads_both_products_and_keeps_filename_on_repeat(self):
        for _ in range(2):
            result = self.invoke("--upload-only", str(self.directory))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("test-secret-token", result.stdout + result.stderr)
        self.assertEqual(len(self.requests), 8)
        for index, (path, authorization, parts) in enumerate(self.requests):
            variant = "vuln" if index % 4 < 2 else "safe"
            tool = "sbom" if index % 2 == 0 else "grype"
            endpoint = "sbom" if tool == "sbom" else "observations"
            self.assertEqual(path, f"/api/import/file_upload_{endpoint}_by_name/")
            self.assertEqual(authorization, "APIToken test-secret-token")
            self.assertEqual(parts["product_name"].get_content().strip(), f"FileBox-{variant}")
            self.assertEqual(parts["file"].get_filename(), f"{tool}-{variant}.cdx.json")
            self.assertEqual(json.loads(parts["file"].get_payload(decode=True))["bomFormat"], "CycloneDX")
            if tool == "grype":
                self.assertEqual(parts["suppress_licenses"].get_content().strip(), "true")
                self.assertEqual(parts["docker_image_name_tag"].get_content().strip(), f"filebox:{variant}")
        self.assertEqual(len(list(self.directory.glob("import-*.json"))), 4)

    def test_http_error_stops_import(self):
        self.status = 400
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertIn("HTTP 400", result.stderr)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(list(self.directory.glob("import-*.json")), [])

    def test_redirect_is_not_followed(self):
        self.status = 307
        self.headers["Location"] = self.url + "/should-not-receive-token"
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertIn("HTTP 307", result.stderr)
        self.assertEqual(len(self.requests), 1)

    def test_incomplete_scan_is_not_uploaded(self):
        (self.directory / "scan-complete.json").unlink()
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.requests, [])

    def test_invalid_report_is_not_uploaded(self):
        (self.directory / "grype-safe.cdx.json").write_text("[]")
        result = self.invoke("--upload-only", str(self.directory))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.requests, [])

    @unittest.skipIf(os.name == "nt", "Scanner stubs use POSIX executables; run in WSL")
    def test_scanner_failure_is_not_uploaded(self):
        tools = self.directory / "bin"
        tools.mkdir()
        for name in ("docker", "syft", "grype"):
            executable = tools / name
            executable.write_text("#!/bin/sh\nexit 7\n")
            executable.chmod(0o755)
        result = self.invoke("--upload", env={"PATH": str(tools)})
        self.assertEqual(result.returncode, 1)
        self.assertIn("exit status 7", result.stderr)
        self.assertEqual(self.requests, [])


class ScanTest(unittest.TestCase):
    def test_falco_rejects_empty_and_malformed_exports(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            source = directory / "events.jsonl"
            for content in ("", "not json", "{}", "[]"):
                with self.subTest(content=content):
                    source.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        scanner.prepare_falco(directory, source)
            self.assertFalse((directory / "falco-events").exists())

    def test_kubescape_sarif_maps_failed_controls(self):
        report = scanner.read_json(KUBESCAPE_EXPORT)
        sarif = scanner.kubescape_sarif(report)
        results = sarif["runs"][0]["results"]
        by_id = {item["ruleId"]: item for item in results}
        self.assertEqual(by_id["KS-C-0270"]["level"], "error")
        self.assertEqual(by_id["KS-C-0271"]["level"], "error")
        self.assertTrue(any("demo-vuln" in item["message"]["text"] for item in results))
        self.assertTrue(any("demo-safe" in item["message"]["text"] for item in results))

    def test_prepare_kubescape_writes_valid_sarif(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            files = scanner.prepare_kubescape(directory, KUBESCAPE_EXPORT)
            self.assertEqual(files, ["kubescape.sarif"])
            scanner.validate_sarif(directory / "kubescape.sarif")

    def test_falco_priority_mapping(self):
        event = json.loads(FALCO_EXPORT.read_text(encoding="utf-8"))
        for priority, level in scanner.FALCO_LEVELS.items():
            with self.subTest(priority=priority):
                event["priority"] = priority.title()
                report = scanner.falco_sarif(event, "a" * 64)
                self.assertEqual(report["runs"][0]["results"][0]["level"], level)

    def test_scan_uses_same_image_ids_and_includes_trivy_and_falco_in_manifest(self):
        commands = []
        ids = {"filebox:vuln": "sha256:" + "a" * 64, "filebox:safe": "sha256:" + "b" * 64}

        def fake_run(*command, capture=False, output=None):
            commands.append(command)
            if command[:3] == ("docker", "image", "inspect"):
                return ids[command[-1]]
            if "--version" in command or command[-1] == "version":
                return "test-version"
            if command[:3] == ("grype", "db", "status"):
                return "{}"
            if output is not None:
                scanner.write_json(output, {"bomFormat": "CycloneDX", "vulnerabilities": []})
                return
            for index, arg in enumerate(command):
                if arg == "-o":
                    format_name, file_path = command[index + 1].split("=", 1)
                    if format_name == "cyclonedx-json":
                        data = {"bomFormat": "CycloneDX", "components": [{"name": "test-package"}]}
                    elif command[0] == "grype":
                        data = {"matches": []}
                    else:
                        data = {}
                    scanner.write_json(Path(file_path), data)

        with tempfile.TemporaryDirectory() as temp, patch.object(scanner, "PROJECT", Path(temp)), \
                patch.object(scanner.shutil, "which", return_value="stub"), patch.object(scanner, "run", side_effect=fake_run):
            directory = scanner.scan(falco_report=FALCO_EXPORT, kubescape_report=KUBESCAPE_EXPORT)
            marker = scanner.read_json(directory / "scan-complete.json")
            self.assertEqual(marker["images"], ids)
            self.assertEqual(len(marker["files"]), 8)
            self.assertIn("kubescape.sarif", marker["files"])
            scanner.validate_reports(directory)
        syft = [command for command in commands if command[0] == "syft" and "--source-name" in command]
        trivy = [command for command in commands if "--image-src" in command]
        self.assertEqual([command[1] for command in syft], [f"docker:{value}" for value in ids.values()])
        self.assertEqual([command[-1] for command in trivy], list(ids.values()))
        for command in trivy:
            self.assertIn("vuln", command)
            self.assertIn("cyclonedx", command)
            self.assertIn("/var/run/docker.sock:/var/run/docker.sock", command)


if __name__ == "__main__":
    unittest.main()
