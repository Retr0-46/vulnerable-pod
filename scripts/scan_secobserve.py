#!/usr/bin/env python3
"""Scan both FileBox images and import SBOM, Grype, Trivy, Falco and Kubescape reports."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib import error, parse, request
import uuid

PROJECT = Path(__file__).resolve().parent.parent
TARGETS = ("vuln", "safe")
TRIVY_IMAGE = "mirror.gcr.io/aquasec/trivy:0.77.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# SecObserve's generic SARIF parser maps error/warning/note to High/Medium/Low.
# This adapter policy is not a CVSS score; the original priority is preserved.
FALCO_LEVELS = {
    "emergency": "error", "alert": "error", "critical": "error", "error": "error",
    "warning": "warning", "notice": "note", "informational": "note", "debug": "note",
}
KUBESCAPE_LEVELS = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "unknown": "note",
}


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run(*command, capture=False, output=None):
    print("+", " ".join(map(str, command)), flush=True)
    try:
        if output is not None:
            with output.open("w", encoding="utf-8") as stream:
                subprocess.run(command, check=True, text=True, encoding="utf-8", errors="replace", stdout=stream)
            return None
        result = subprocess.run(command, check=True, text=True, encoding="utf-8", errors="replace", capture_output=capture)
    except subprocess.CalledProcessError as exc:
        if capture and exc.stderr:
            print(exc.stderr.strip(), file=sys.stderr)
        raise
    return result.stdout.strip() if capture else None


def validate_cyclonedx(path, require_components=False):
    report = read_json(path)
    if not isinstance(report, dict) or report.get("bomFormat") != "CycloneDX":
        raise ValueError(f"Invalid CycloneDX report: {path.name}")
    if require_components and not report.get("components"):
        raise ValueError(f"SBOM {path.name} has no components. Import stopped.")


def validate_sarif(path, one_result=False):
    report = read_json(path)
    runs = report.get("runs") if isinstance(report, dict) else None
    if (not isinstance(report, dict) or report.get("version") != "2.1.0"
            or report.get("$schema") != SARIF_SCHEMA
            or not isinstance(runs, list) or len(runs) != 1
            or not isinstance(runs[0], dict)
            or not isinstance(runs[0].get("results"), list)):
        raise ValueError(f"Invalid SARIF report: {path.name}")
    results = runs[0]["results"]
    if one_result and (len(results) != 1 or not isinstance(results[0], dict)):
        raise ValueError(f"Invalid Falco SARIF report: {path.name}")
    if any(not isinstance(item, dict) for item in results):
        raise ValueError(f"Invalid SARIF result: {path.name}")


def validate_reports(directory):
    marker = directory / "scan-complete.json"
    if marker.exists():
        # New runs list every required input, including optional scanners. Missing
        # reports must not turn a complete multi-scanner run into a partial import.
        manifest = read_json(marker)
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files", []), list):
            raise ValueError("Invalid scan-complete.json")
        for relative in manifest.get("files", []):
            if not isinstance(relative, str):
                raise ValueError("Invalid report name in scan-complete.json")
            path = (directory / relative).resolve()
            if not path.is_relative_to(directory.resolve()) or not path.is_file():
                raise ValueError(f"Report from a complete run is missing: {relative}")
    for variant in TARGETS:
        validate_cyclonedx(directory / f"sbom-{variant}.cdx.json", require_components=True)
        validate_cyclonedx(directory / f"grype-{variant}.cdx.json")
        trivy = directory / f"trivy-{variant}.cdx.json"
        if trivy.exists():
            validate_cyclonedx(trivy)
    for path in sorted((directory / "falco-events").glob("falco-*.sarif")):
        validate_sarif(path, one_result=True)
    kubescape = directory / "kubescape.sarif"
    if kubescape.exists():
        validate_sarif(kubescape)


def falco_sarif(event, event_id):
    """One event per vulnerability check: later exports cannot resolve history."""
    priority = event["priority"]
    rule = event["rule"]
    title = f"{rule} [{event['time']} / {event_id[:12]}]"
    rule_id = "FALCO-" + hashlib.sha256(rule.encode()).hexdigest()[:16]
    message = (
        "Falco runtime event imported through a SARIF compatibility adapter.\n"
        "Severity is an adapter mapping of Falco priority, not CVSS.\n"
        f"Time: {event['time']}\nPriority: {priority}\n\n{event['output']}\n\n"
        "Original Falco event:\n```json\n"
        + json.dumps(event, ensure_ascii=False, indent=2) + "\n```"
    )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Falco runtime adapter",
                "rules": [{"id": rule_id, "name": title,
                           "shortDescription": {"text": rule}}],
            }},
            "results": [{
                "ruleId": rule_id,
                "level": FALCO_LEVELS[priority.lower()],
                "message": {"text": message},
                "properties": {"falco_event_id": event_id, "falco_event": event},
            }],
        }],
    }


def prepare_falco(directory, source=None):
    if source is None:
        candidates = list((PROJECT / "reports").glob("falco-*/falco-alerts.jsonl"))
        source = max(candidates, key=lambda path: path.stat().st_mtime) if candidates else None
    if source is None:
        print("Falco: reports/falco-*/falco-alerts.jsonl not found; skipped.", flush=True)
        return []
    source = source.resolve()
    # Read/validate the whole export before generating importable observations.
    raw = source.read_text(encoding="utf-8-sig")
    events = {}
    for number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Falco JSONL line {number}: {exc.msg}") from None
        if (not isinstance(event, dict)
                or any(not isinstance(event.get(key), str) or not event[key].strip()
                       for key in ("rule", "priority", "time", "output"))
                or not isinstance(event.get("output_fields"), dict)):
            raise ValueError(f"Falco JSONL line {number}: rule, priority, time, output and output_fields are required")
        if event["priority"].lower() not in FALCO_LEVELS:
            raise ValueError(f"Falco JSONL line {number}: unknown priority {event['priority']}")
        canonical = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        event_id = hashlib.sha256(canonical.encode()).hexdigest()
        events[event_id] = event
    if not events:
        raise ValueError(f"Falco JSONL is empty: {source}. Save an alert or use --skip-falco.")
    (directory / "falco-source.jsonl").write_text(raw, encoding="utf-8")
    event_dir = directory / "falco-events"
    event_dir.mkdir()
    files = []
    for event_id, event in events.items():
        path = event_dir / f"falco-{event_id}.sarif"
        write_json(path, falco_sarif(event, event_id))
        files.append(path.relative_to(directory).as_posix())
    write_json(directory / "falco-source.json", {"source": str(source), "events": len(events)})
    print(f"Falco: {source}; events to import: {len(events)}", flush=True)
    return files


def kubescape_sarif(report):
    """Convert failed Kubescape controls to one SARIF file for SecObserve."""
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("Invalid Kubescape report: results list is missing")
    rules = {}
    results = []
    for resource in report["results"]:
        if not isinstance(resource, dict) or not isinstance(resource.get("controls"), list):
            raise ValueError("Invalid Kubescape report: resource or controls list is missing")
        resource_id = str(resource.get("resourceID", "unknown resource"))
        for control in resource["controls"]:
            if not isinstance(control, dict):
                raise ValueError("Invalid Kubescape control entry")
            status = control.get("status")
            state = status.get("status") if isinstance(status, dict) else status
            if state != "failed":
                continue
            control_id = str(control.get("controlID", "unknown"))
            name = str(control.get("name", control_id))
            severity = str(control.get("severity", "Unknown"))
            level = KUBESCAPE_LEVELS.get(severity.lower(), "note")
            rule_id = f"KS-{control_id}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f"{control_id} {name}",
                    "shortDescription": {"text": name},
                }
            message = (
                f"Kubescape control {control_id}: {name}.\n"
                f"Resource: {resource_id}\n"
                f"Severity: {severity}\n"
                f"Status: {state}\n"
                "The original Kubescape control is in the result properties."
            )
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": resource_id}}}],
                "properties": {
                    "kubescape_control_id": control_id,
                    "kubescape_resource_id": resource_id,
                    "kubescape_control": control,
                },
            })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Kubescape config adapter",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }


def prepare_kubescape(directory, source=None):
    if source is None:
        candidates = list((PROJECT / "reports").glob("**/kubescape-nsa.json"))
        source = max(candidates, key=lambda path: path.stat().st_mtime) if candidates else None
    if source is None:
        print("Kubescape: kubescape-nsa.json not found; skipped.", flush=True)
        return []
    source = source.resolve()
    report = read_json(source)
    sarif = kubescape_sarif(report)
    path = directory / "kubescape.sarif"
    write_json(path, sarif)
    try:
        shown_source = source.relative_to(PROJECT).as_posix()
    except ValueError:
        shown_source = source.name
    write_json(directory / "kubescape-source.json", {
        "source": shown_source,
        "findings": len(sarif["runs"][0]["results"]),
    })
    print(f"Kubescape: {shown_source}; findings for import: {len(sarif['runs'][0]['results'])}", flush=True)
    return ["kubescape.sarif"]


def scan(trivy_image=TRIVY_IMAGE, skip_trivy=False, falco_report=None, skip_falco=False,
         kubescape_report=None, skip_kubescape=False):
    for tool in ("docker", "syft", "grype"):
        if not shutil.which(tool):
            raise ValueError(f"{tool} was not found. Install it and run the script in WSL.")

    # Resolve tags first; all image scanners use these same exact local images.
    images = {}
    for variant in TARGETS:
        image = f"filebox:{variant}"
        images[image] = run("docker", "image", "inspect", "--format", "{{.Id}}", image, capture=True)

    reports = PROJECT / "reports"
    reports.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    directory = Path(tempfile.mkdtemp(prefix=f"secobserve-{stamp}-", dir=reports))
    print(f"Reports: {directory}", flush=True)
    write_json(directory / "images.json", images)
    versions = {
        "syft": run("syft", "version", capture=True),
        "grype": run("grype", "version", capture=True),
    }
    trivy = ["docker", "run", "--rm",
             "-v", "/var/run/docker.sock:/var/run/docker.sock",
             "-v", "filebox-trivy-cache:/root/.cache/",
             "-e", "TRIVY_DB_REPOSITORY=mirror.gcr.io/aquasec/trivy-db", trivy_image]
    if not skip_trivy:
        versions["trivy"] = run(*trivy, "--version", capture=True)
        versions["trivy_image"] = trivy_image
    write_json(directory / "tool-versions.json", versions)
    files = []

    for variant in TARGETS:
        image = f"filebox:{variant}"
        run("syft", f"docker:{images[image]}", "--source-name", image,
            "-o", f"syft-json={directory / f'syft-{variant}.json'}",
            "-o", f"cyclonedx-json={directory / f'sbom-{variant}.cdx.json'}")
        run("grype", f"sbom:{directory / f'syft-{variant}.json'}",
            "-o", f"json={directory / f'grype-{variant}.json'}",
            "-o", f"cyclonedx-json={directory / f'grype-{variant}.cdx.json'}")
        files.extend([f"sbom-{variant}.cdx.json", f"grype-{variant}.cdx.json"])
        findings = read_json(directory / f"grype-{variant}.json")
        counts = Counter(match["vulnerability"]["severity"] for match in findings["matches"])
        print(f"{image}: {len(findings['matches'])} Grype matches; {dict(counts)}", flush=True)
        if not skip_trivy:
            name = f"trivy-{variant}.cdx.json"
            run(*trivy, "image", "--quiet", "--image-src", "docker", "--scanners", "vuln",
                "--format", "cyclonedx", images[image], output=directory / name)
            files.append(name)
            report = read_json(directory / name)
            print(f"{image}: Trivy vulnerabilities: {len(report.get('vulnerabilities', []))}", flush=True)

    if not skip_falco:
        files.extend(prepare_falco(directory, falco_report))
    if not skip_kubescape:
        files.extend(prepare_kubescape(directory, kubescape_report))
    validate_reports(directory)
    write_json(directory / "grype-db.json", json.loads(run("grype", "db", "status", "-o", "json", capture=True)))
    # Written only after all selected scanners and conversion have succeeded.
    write_json(directory / "scan-complete.json", {"images": images, "files": files})
    return directory


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api_base_url(value):
    parts = parse.urlsplit(value)
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or parts.username or parts.password or parts.query or parts.fragment):
        raise ValueError("API URL must be an http(s) backend URL without login, query or fragment")
    path = parts.path.rstrip("/")
    if path not in ("", "/api"):
        raise ValueError("API URL must end with /api or contain the backend address only")
    return parse.urlunsplit((parts.scheme, parts.netloc, "/api", "", ""))


def upload_file(opener, base_url, token, endpoint, fields, path):
    boundary = uuid.uuid4().hex
    chunks = []
    for name, value in fields.items():
        chunks.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    chunks.extend([
        (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{path.name}"\r\n'
         'Content-Type: application/json\r\n\r\n').encode(),
        path.read_bytes(),
        f"\r\n--{boundary}--\r\n".encode(),
    ])
    req = request.Request(f"{base_url}/import/{endpoint}/", data=b"".join(chunks), headers={
        "Authorization": f"APIToken {token}",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Accept": "application/json",
    }, method="POST")
    try:
        with opener.open(req, timeout=120) as response:
            return json.load(response)
    except error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace").replace(token, "[hidden]")
        raise ValueError(f"SecObserve HTTP {exc.code}: {details[:1500]}") from None
    except (error.URLError, TimeoutError) as exc:
        raise ValueError(f"SecObserve is not reachable: {exc}. Check the backend URL and containers.") from None


def upload(directory, base_url, token, falco_product="FileBox-runtime", config_product="FileBox-config"):
    if not (directory / "scan-complete.json").is_file():
        raise ValueError("scan-complete.json is missing. Use a completed run folder for this script.")
    validate_reports(directory)
    handlers = [NoRedirect()]
    host = parse.urlsplit(base_url).hostname
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost"):
        handlers.append(request.ProxyHandler({}))
    opener = request.build_opener(*handlers)

    for variant in TARGETS:
        product = f"FileBox-{variant}"
        print(f"Import to {product}...", flush=True)
        sbom_result = upload_file(opener, base_url, token, "file_upload_sbom_by_name",
                                  {"product_name": product}, directory / f"sbom-{variant}.cdx.json")
        write_json(directory / f"import-sbom-{variant}.json", sbom_result)
        print("SBOM:", json.dumps(sbom_result, ensure_ascii=False), flush=True)
        for scanner in ("grype", "trivy"):
            path = directory / f"{scanner}-{variant}.cdx.json"
            if not path.exists():  # Also accept completed runs from the older script.
                continue
            result = upload_file(opener, base_url, token, "file_upload_observations_by_name", {
                "product_name": product,
                "docker_image_name_tag": f"filebox:{variant}",
                "suppress_licenses": "true",
            }, path)
            write_json(directory / f"import-{scanner}-{variant}.json", result)
            print(f"{scanner}:", json.dumps(result, ensure_ascii=False), flush=True)

    for path in sorted((directory / "falco-events").glob("falco-*.sarif")):
        print(f"Import Falco to {falco_product}: {path.name}", flush=True)
        result = upload_file(opener, base_url, token, "file_upload_observations_by_name", {
            "product_name": falco_product,
            "service": "falco",
            "suppress_licenses": "true",
        }, path)
        write_json(directory / f"import-{path.stem}.json", result)
        print("Falco:", json.dumps(result, ensure_ascii=False), flush=True)

    kubescape = directory / "kubescape.sarif"
    if kubescape.exists():
        print(f"Import Kubescape to {config_product}: {kubescape.name}", flush=True)
        result = upload_file(opener, base_url, token, "file_upload_observations_by_name", {
            "product_name": config_product,
            "service": "kubescape",
            "suppress_licenses": "true",
        }, kubescape)
        write_json(directory / "import-kubescape.json", result)
        print("Kubescape:", json.dumps(result, ensure_ascii=False), flush=True)


def main():
    parser = argparse.ArgumentParser(description="Syft + Grype + Trivy + Falco + Kubescape for FileBox to SecObserve")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--upload", action="store_true", help="upload the new reports to SecObserve after scanning")
    mode.add_argument("--upload-only", type=Path, metavar="DIR", help="upload a completed run without scanning again")
    parser.add_argument("--api-url", default=os.environ.get("SO_API_BASE_URL", "http://secobserve-backend.localhost/api"),
                        help="backend API URL (also SO_API_BASE_URL)")
    parser.add_argument("--trivy-image", default=TRIVY_IMAGE, help="Trivy Docker image for a new scan")
    parser.add_argument("--skip-trivy", action="store_true", help="skip Trivy in a new run")
    falco = parser.add_mutually_exclusive_group()
    falco.add_argument("--falco-report", type=Path, metavar="JSONL",
                       help="Falco JSONL. Default: latest reports/falco-*/falco-alerts.jsonl")
    falco.add_argument("--skip-falco", action="store_true", help="skip Falco in a new run")
    parser.add_argument("--falco-product", default="FileBox-runtime", help="product for Falco runtime events")
    parser.add_argument("--kubescape-report", type=Path, metavar="JSON",
                        help="Kubescape JSON. Default: latest reports/**/kubescape-nsa.json")
    parser.add_argument("--skip-kubescape", action="store_true", help="skip Kubescape in a new run")
    parser.add_argument("--config-product", default="FileBox-config", help="product for Kubescape config findings")
    args = parser.parse_args()
    if args.upload_only and (args.skip_trivy or args.skip_falco or args.falco_report
                             or args.skip_kubescape or args.kubescape_report):
        parser.error("--upload-only uses existing reports and ignores scan options")
    directory = args.upload_only.resolve() if args.upload_only else None
    try:
        uploading = args.upload or args.upload_only is not None
        if uploading:
            base_url = api_base_url(args.api_url)
            token = os.environ.get("SO_API_TOKEN", "").strip()
            if not token:
                if not sys.stdin.isatty():
                    raise ValueError("Set SO_API_TOKEN for a non-interactive run")
                token = getpass.getpass("SecObserve user API token (hidden input): ").strip()
            if not token or any(char.isspace() for char in token):
                raise ValueError("API token is empty or contains spaces")
        if directory is None:
            directory = scan(args.trivy_image, args.skip_trivy, args.falco_report, args.skip_falco,
                             args.kubescape_report, args.skip_kubescape)
        if uploading:
            upload(directory, base_url, token, args.falco_product, args.config_product)
            print("All reports from this run were uploaded to SecObserve.")
        else:
            print("Reports are ready. Run this command to upload:")
            print(f"python3 {Path(__file__).resolve()} --upload-only '{directory}' --falco-product '{args.falco_product}'")
        print(f"Report folder: {directory}")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError, EOFError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if directory is not None:
            print(f"Saved reports: {directory}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Redirected Windows streams can default to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        sys.exit(130)
