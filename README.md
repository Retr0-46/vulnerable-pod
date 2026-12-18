# FileBox Container Security Lab

FileBox is a small Go file service with two versions. One is vulnerable on purpose, and the other has fixes. The lab shows how open-source tools find problems in images, Kubernetes settings and running processes, and how SecObserve collects the results in one place.

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/Docker-images-2496ED?style=flat-square&logo=docker&logoColor=white">
  <img alt="Kubernetes" src="https://img.shields.io/badge/Kubernetes-kind-326CE5?style=flat-square&logo=kubernetes&logoColor=white">
  <img alt="Trivy" src="https://img.shields.io/badge/Trivy-Operator-1904DA?style=flat-square">
  <img alt="Falco" src="https://img.shields.io/badge/Falco-runtime-00AEC7?style=flat-square">
  <img alt="SecObserve" src="https://img.shields.io/badge/SecObserve-platform-111111?style=flat-square">
</p>

<p align="center">
  <a href="#what-it-is">What it is</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#results">Results</a> •
  <a href="#project-layout">Project layout</a> •
  <a href="#documents">Documents</a>
</p>

<table>
  <tr>
    <td align="center"><strong>2</strong><br>FileBox versions</td>
    <td align="center"><strong>6</strong><br>open-source tools</td>
    <td align="center"><strong>1</strong><br>Falco alert</td>
    <td align="center"><strong>4</strong><br>SecObserve products</td>
  </tr>
</table>

## What it is

**FileBox** is a small Go HTTP service that takes file uploads, lists and downloads files, and opens ZIP archives. It also serves `/healthz` and `/version`. The repo has two versions of the same service:

- `demo-vuln` keeps old code and old packages on purpose. It has path traversal, Zip Slip, no upload limits and no HTTP timeouts.
- `demo-safe` adds path checks, size limits, HTTP timeouts and a `scratch` image with only the Go standard library.

The lab runs both versions in a kind cluster, scans them with image and Kubernetes tools, triggers a Falco runtime alert and sends the findings to SecObserve.

> [!WARNING]
> Use this project only in a closed lab. FileBox has no login, no access control, no TLS and no safe storage. The `vuln` image is intentionally vulnerable.

## How it works

```mermaid
flowchart LR
    IMG[FileBox images] --> SY[Syft + Grype]
    IMG --> TR[Trivy]
    CL[kind cluster] --> TO[Trivy Operator]
    CL --> FA[Falco event]
    CL --> KB[Kubescape scan]
    SY --> SC[scan_secobserve.py]
    TR --> SC
    FA --> SC
    KB --> SC
    SC --> SO[SecObserve]
    TO -. saved, not uploaded .-> RP[reports/]
```

| Tool | What it checks | Result in this lab |
| --- | --- | --- |
| Syft | Packages in each image (SBOM) | 19 components in `filebox:vuln`, 2 in `filebox:safe` |
| Grype | Known vulnerabilities from the Syft SBOM | 13 High rows (7 issues) in `filebox:vuln`, 0 in `filebox:safe` |
| Trivy CLI | Direct image scan for packages and CVEs | 16 findings in `filebox:vuln` (7 High rows), 0 in `filebox:safe` |
| Trivy Operator | Running workloads in Kubernetes | 2 High and 13 Unknown in `demo-vuln`, 0 High and 8 Unknown in `demo-safe` (retest) |
| Kubescape | Kubernetes settings and limits | C-0270 and C-0271 pass for `demo-safe` and fail for `demo-vuln` (retest) |
| Falco | Running processes | One shell start in `demo-vuln` (rule `Terminal shell in container`) |
| SecObserve | Central view and tracking | Four products with imported findings |

The script [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py) scans both images with Syft, Grype and Trivy. It converts saved Falco events and Kubescape results to SARIF and uploads the SBOM, Grype, Trivy, Falco and Kubescape results to SecObserve. Trivy Operator reports stay in `reports/` and are not uploaded. The [final report](REPORT.md) has all the details.

## Quick start

### Run an image from Docker Hub

```bash
docker run --rm -p 8080:8080 krojiak/vulnerable-pod:vuln
```

For the safe version, use the `safe` tag:

```bash
docker run --rm -p 8080:8080 krojiak/vulnerable-pod:safe
```

Check the version:

```bash
curl http://localhost:8080/version
```

Both images are public on [Docker Hub](https://hub.docker.com/r/krojiak/vulnerable-pod). The `vuln` tag is intentionally vulnerable.

### Build and run in kind

You need Docker, `kubectl` and `kind`. Run these commands in the repo root:

```bash
kind create cluster --name security-lab
docker build -t filebox:vuln ./demo-vuln
docker build -t filebox:safe ./demo-safe
kind load docker-image filebox:vuln filebox:safe --name security-lab
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/
kubectl -n security-lab wait --for=condition=Ready pod --all --timeout=120s
```

Open the vulnerable app:

```bash
kubectl -n security-lab port-forward service/demo-vuln 8081:8080
```

Then open <http://127.0.0.1:8081>. For the safe app, use the `demo-safe` service and local port `8082`.

The full setup also uses Trivy Operator, Falco, Kubescape, Syft, Grype and SecObserve. The [full lab guide](docs/DEMO.md) has the commands for the full run and assumes the tools and an existing SecObserve stack are installed.

### Scan, upload and test

Scanning and import need more setup:

- Create the SecObserve products `FileBox-vuln`, `FileBox-safe`, `FileBox-runtime` and `FileBox-config`.
- Create a User API token with import rights in all four products.
- Install Python 3, Docker (with Compose for the tests), Syft and Grype, and build the local images `filebox:vuln` and `filebox:safe`.

The script asks for the token and does not show it on screen, or reads `SO_API_TOKEN`. The default backend URL is `http://secobserve-backend.localhost/api`; use `--api-url` or `SO_API_BASE_URL` for another URL.

```bash
python3 scripts/scan_secobserve.py --upload
./tests/run.sh
python3 tests/test_scan_secobserve.py -v
```

To send a finished run again without a new scan, use `python3 scripts/scan_secobserve.py --upload-only <run-folder>`. See [tests/README.md](tests/README.md) for the checks and test counts.

## Results

The `vuln` image has old packages and old code, while the `safe` image has 0 Grype findings and 0 direct Trivy findings in the saved scans.

- The 13 Grype rows are 7 issues, because each BusyBox CVE appears under three package names.
- Trivy Operator also shows Unknown rows for both workloads, because its rootfs scan can include the Trivy binary and the YAML export has no target paths.
- Kubescape passes C-0270 and C-0271 for `demo-safe` after the fix, and Falco reports a deliberate shell start in `demo-vuln`.

<p align="center">
  <img src="screenshots/SecObserve_trivy_grype.png" alt="Grype and Trivy findings in SecObserve" width="100%">
</p>

<p align="center"><em>Grype and Trivy findings in SecObserve for the vulnerable image.</em></p>

The first Kubescape scan is marked degraded and skips 5 controls, so it is not a full cluster check. The [final report](REPORT.md) explains this and the Trivy Operator rows.

Saved data:

| Data | Path |
| --- | --- |
| Initial Trivy Operator reports | [`reports/trivy-vuln.yaml`](reports/trivy-vuln.yaml), [`reports/trivy-safe.yaml`](reports/trivy-safe.yaml) |
| Retest reports (Trivy Operator and Kubescape) | [`reports/resources-retest-vQPqoC5P/`](reports/resources-retest-vQPqoC5P/) |
| Falco event | [`reports/falco-1nAgR5at/`](reports/falco-1nAgR5at/) |
| Kubescape, Syft and Grype (static set) | [`reports/static-LkOepYGv/`](reports/static-LkOepYGv/) |
| Direct Trivy scan (18 Dec, separate image IDs) | [`reports/direct-trivy-20261218/`](reports/direct-trivy-20261218/) |

## Project layout

| Path | Contents |
| --- | --- |
| [`demo-vuln/`](demo-vuln/) | Vulnerable Go app and Dockerfile |
| [`demo-safe/`](demo-safe/) | Safe Go app and Dockerfile |
| [`k8s/`](k8s/) | Namespace, Deployments, Services and NetworkPolicy |
| [`helm/`](helm/) | Trivy Operator values |
| [`scripts/`](scripts/) | SecObserve scan and import script |
| [`tests/`](tests/) | Go and Python tests |
| [`reports/`](reports/) | Saved scan and runtime reports |
| [`screenshots/`](screenshots/) | Screenshots from the lab |
| [`docs/`](docs/) | Full lab guide and project task |
| [`REPORT.md`](REPORT.md) | Final report |

## Documents

| Document | What is inside |
| --- | --- |
| [Final report](REPORT.md) | Setup, scans, SecObserve import, problems and conclusion |
| [Full lab guide](docs/DEMO.md) | Rebuild the lab and run all steps |
| [Project task](docs/PROJECT.md) | Task and tool list |
| [Test guide](tests/README.md) | What the tests check and how to run them |

Course project by Mark Borodin, Ruslan Ustinov, Arthur Aipov and Andrei Rastopshin. Team roles are in the [final report](REPORT.md).
