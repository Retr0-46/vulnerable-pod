#!/usr/bin/env python3
"""Scan both FileBox images and import SBOMs, Grype, Trivy and Falco reports."""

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
        raise ValueError(f"Некорректный CycloneDX: {path.name}")
    if require_components and not report.get("components"):
        raise ValueError(f"SBOM {path.name} не содержит компонентов; импорт остановлен")


def validate_reports(directory):
    marker = directory / "scan-complete.json"
    if marker.exists():
        # New runs list every required input, including optional scanners. Missing
        # reports must not turn a complete multi-scanner run into a partial import.
        manifest = read_json(marker)
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files", []), list):
            raise ValueError("Некорректный scan-complete.json")
        for relative in manifest.get("files", []):
            if not isinstance(relative, str):
                raise ValueError("Некорректное имя отчёта в scan-complete.json")
            path = (directory / relative).resolve()
            if not path.is_relative_to(directory.resolve()) or not path.is_file():
                raise ValueError(f"Не найден отчёт завершённого запуска: {relative}")
    for variant in TARGETS:
        validate_cyclonedx(directory / f"sbom-{variant}.cdx.json", require_components=True)
        validate_cyclonedx(directory / f"grype-{variant}.cdx.json")
        trivy = directory / f"trivy-{variant}.cdx.json"
        if trivy.exists():
            validate_cyclonedx(trivy)
    for path in sorted((directory / "falco-events").glob("falco-*.sarif")):
        report = read_json(path)
        runs = report.get("runs") if isinstance(report, dict) else None
        if (not isinstance(report, dict) or report.get("version") != "2.1.0"
                or report.get("$schema") != SARIF_SCHEMA
                or not isinstance(runs, list) or len(runs) != 1
                or not isinstance(runs[0], dict)
                or not isinstance(runs[0].get("results"), list)
                or len(runs[0]["results"]) != 1
                or not isinstance(runs[0]["results"][0], dict)):
            raise ValueError(f"Некорректный SARIF Falco: {path.name}")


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
        print("Falco: reports/falco-*/falco-alerts.jsonl не найден; Falco пропущен.", flush=True)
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
            raise ValueError(f"Falco JSONL, строка {number}: {exc.msg}") from None
        if (not isinstance(event, dict)
                or any(not isinstance(event.get(key), str) or not event[key].strip()
                       for key in ("rule", "priority", "time", "output"))
                or not isinstance(event.get("output_fields"), dict)):
            raise ValueError(f"Falco JSONL, строка {number}: нужны rule, priority, time, output и output_fields")
        if event["priority"].lower() not in FALCO_LEVELS:
            raise ValueError(f"Falco JSONL, строка {number}: неизвестный priority {event['priority']}")
        canonical = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        event_id = hashlib.sha256(canonical.encode()).hexdigest()
        events[event_id] = event
    if not events:
        raise ValueError(f"Falco JSONL пуст: {source}; сначала сохраните алерт или используйте --skip-falco")
    (directory / "falco-source.jsonl").write_text(raw, encoding="utf-8")
    event_dir = directory / "falco-events"
    event_dir.mkdir()
    files = []
    for event_id, event in events.items():
        path = event_dir / f"falco-{event_id}.sarif"
        write_json(path, falco_sarif(event, event_id))
        files.append(path.relative_to(directory).as_posix())
    write_json(directory / "falco-source.json", {"source": str(source), "events": len(events)})
    print(f"Falco: {source}; событий для импорта: {len(events)}", flush=True)
    return files


def scan(trivy_image=TRIVY_IMAGE, skip_trivy=False, falco_report=None, skip_falco=False):
    for tool in ("docker", "syft", "grype"):
        if not shutil.which(tool):
            raise ValueError(f"Не найден {tool}. Запускайте скрипт в WSL с установленными инструментами")

    # Resolve tags first; all image scanners use these same exact local images.
    images = {}
    for variant in TARGETS:
        image = f"filebox:{variant}"
        images[image] = run("docker", "image", "inspect", "--format", "{{.Id}}", image, capture=True)

    reports = PROJECT / "reports"
    reports.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    directory = Path(tempfile.mkdtemp(prefix=f"secobserve-{stamp}-", dir=reports))
    print(f"Отчёты: {directory}", flush=True)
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
        print(f"{image}: {len(findings['matches'])} совпадений Grype; {dict(counts)}", flush=True)
        if not skip_trivy:
            name = f"trivy-{variant}.cdx.json"
            run(*trivy, "image", "--quiet", "--image-src", "docker", "--scanners", "vuln",
                "--format", "cyclonedx", images[image], output=directory / name)
            files.append(name)
            report = read_json(directory / name)
            print(f"{image}: уязвимостей Trivy: {len(report.get('vulnerabilities', []))}", flush=True)

    if not skip_falco:
        files.extend(prepare_falco(directory, falco_report))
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
        raise ValueError("API URL должен быть http(s) URL backend без логина, query и fragment")
    path = parts.path.rstrip("/")
    if path not in ("", "/api"):
        raise ValueError("API URL должен оканчиваться на /api либо содержать только адрес backend")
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
        details = exc.read().decode("utf-8", errors="replace").replace(token, "[скрыто]")
        raise ValueError(f"SecObserve HTTP {exc.code}: {details[:1500]}") from None
    except (error.URLError, TimeoutError) as exc:
        raise ValueError(f"SecObserve недоступен: {exc}. Проверьте адрес backend и запущенные контейнеры") from None


def upload(directory, base_url, token, falco_product="FileBox-runtime"):
    if not (directory / "scan-complete.json").is_file():
        raise ValueError("Нет scan-complete.json: используйте каталог завершённого запуска этого скрипта")
    validate_reports(directory)
    handlers = [NoRedirect()]
    host = parse.urlsplit(base_url).hostname
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost"):
        handlers.append(request.ProxyHandler({}))
    opener = request.build_opener(*handlers)

    for variant in TARGETS:
        product = f"FileBox-{variant}"
        print(f"Импорт в {product}...", flush=True)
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
        print(f"Импорт Falco в {falco_product}: {path.name}", flush=True)
        result = upload_file(opener, base_url, token, "file_upload_observations_by_name", {
            "product_name": falco_product,
            "service": "falco",
            "suppress_licenses": "true",
        }, path)
        write_json(directory / f"import-{path.stem}.json", result)
        print("Falco:", json.dumps(result, ensure_ascii=False), flush=True)


def main():
    parser = argparse.ArgumentParser(description="Syft + Grype + Trivy + Falco → SecObserve для FileBox")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--upload", action="store_true", help="после сбора отчётов загрузить их в SecObserve")
    mode.add_argument("--upload-only", type=Path, metavar="DIR", help="загрузить завершённый запуск без сканирования")
    parser.add_argument("--api-url", default=os.environ.get("SO_API_BASE_URL", "http://secobserve-backend.localhost/api"),
                        help="адрес API backend (также SO_API_BASE_URL)")
    parser.add_argument("--trivy-image", default=TRIVY_IMAGE, help="Docker-образ Trivy для нового сканирования")
    parser.add_argument("--skip-trivy", action="store_true", help="не включать Trivy в новый запуск")
    falco = parser.add_mutually_exclusive_group()
    falco.add_argument("--falco-report", type=Path, metavar="JSONL",
                       help="Falco JSONL; по умолчанию последний reports/falco-*/falco-alerts.jsonl")
    falco.add_argument("--skip-falco", action="store_true", help="не включать Falco в новый запуск")
    parser.add_argument("--falco-product", default="FileBox-runtime", help="продукт для runtime-событий Falco")
    args = parser.parse_args()
    if args.upload_only and (args.skip_trivy or args.skip_falco or args.falco_report):
        parser.error("--upload-only использует готовые отчёты; параметры сканирования с ним не применяются")
    directory = args.upload_only.resolve() if args.upload_only else None
    try:
        uploading = args.upload or args.upload_only is not None
        if uploading:
            base_url = api_base_url(args.api_url)
            token = os.environ.get("SO_API_TOKEN", "").strip()
            if not token:
                if not sys.stdin.isatty():
                    raise ValueError("Для неинтерактивного запуска задайте SO_API_TOKEN")
                token = getpass.getpass("API-токен пользователя SecObserve (ввод скрыт): ").strip()
            if not token or any(char.isspace() for char in token):
                raise ValueError("API-токен пуст или содержит пробелы")
        if directory is None:
            directory = scan(args.trivy_image, args.skip_trivy, args.falco_report, args.skip_falco)
        if uploading:
            upload(directory, base_url, token, args.falco_product)
            print("Все отчёты этого запуска загружены в SecObserve.")
        else:
            print("Отчёты готовы. Для импорта запустите:")
            print(f"python3 {Path(__file__).resolve()} --upload-only '{directory}' --falco-product '{args.falco_product}'")
        print(f"Каталог отчётов: {directory}")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError, EOFError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        if directory is not None:
            print(f"Сохранённые отчёты: {directory}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Redirected Windows streams can default to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nОстановлено.", file=sys.stderr)
        sys.exit(130)
