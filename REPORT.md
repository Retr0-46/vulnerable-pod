# Container Vulnerability Scanning with Open-Source Tools

## Links

- Application repository: <https://github.com/Retr0-46/vulnerable-pod>
- Docker Hub image repository: **TODO: add the public Docker Hub URL for the `vuln` and `safe` tags**.
- Demo video: **TODO: add the final video URL**.
- Step-by-step demo guide: [`docs/DEMO.md`](docs/DEMO.md)

## Project goal and team roles

Vulnerable-Pod is a small study project that shows what image scans can find in a container and what runtime monitoring can find in Kubernetes. FileBox is a small Go HTTP service with two versions. One keeps old code and old packages, and the other adds fixes. The report compares packages, settings and process events.

| Name | Main role | Duties |
| --- | --- | --- |
| Mark Borodin | Application and scan data | Developed FileBox and collected scan reports and runtime logs. |
| Ruslan Ustinov | Trivy analysis | Analyzed the Trivy findings and their relevance to FileBox. |
| Arthur Aipov | Images, manifests and tests | Wrote the Dockerfiles, Kubernetes manifests and regression tests. |
| Andrei Rastopshin | SecObserve, report and demo | Set up SecObserve, products and API tokens. Imported the reports, checked the findings and took the screenshots. Wrote the final report and recorded the demo video. |

## I. Environment preparation

The lab ran on a Windows host with Ubuntu in WSL2 and Docker Desktop for the containers. A kind cluster named `security-lab` was the isolated Kubernetes setup. The app objects ran in the `security-lab` namespace, Trivy Operator ran in `trivy-system`, and Falco ran in `falco`. SecObserve ran in a separate Docker Compose stack.

| Tool | Job | Where it ran |
| --- | --- | --- |
| kind, kubectl, Docker | Cluster and image control | WSL2 and Docker Desktop |
| Trivy Operator | Continuous vulnerability and config reports for Kubernetes workloads | `trivy-system` namespace |
| Falco | Runtime system call detection | Kubernetes cluster |
| Kubescape | Kubernetes control and workload config checks | WSL2 CLI |
| Syft | Software Bill of Materials (SBOM) generation | WSL2 CLI |
| Grype | Vulnerability match against the Syft SBOM | WSL2 CLI |
| Trivy CLI | Direct image vulnerability scan | Docker container via the Docker socket |
| SecObserve | Finding collection and review | Docker Compose |

The saved static report set used Kubescape 4.0.21, Syft 1.57.2 and Grype 0.122.1, while the report upload script from Section IV uses Trivy 0.77.0 in Docker. The saved image records are in [`images.json`](reports/static-LkOepYGv/images.json).

### Setup evidence

This section shows the lab setup in order, starting with the kind cluster, then the two FileBox versions and the scanners. FileBox has two versions, `demo-safe` and `demo-vuln`, and Section II explains them.

![kind cluster creation](screenshots/create_kb_cluster.png)

*Figure 1. The security-lab kind cluster is ready after creation.*

![FileBox Pods and resource settings](screenshots/created_filebox_pods.png)

*Figure 2. Resource settings of the two FileBox Deployments in the security-lab namespace.*

![FileBox and Trivy Operator Pods](screenshots/trivy_vuln_safe_pods.png)

*Figure 3. The FileBox Pods and the Trivy Operator Pod are running in the cluster.*

![Falco install](screenshots/falco.png)

*Figure 4. The Falco Pod is installed and ready in the falco namespace.*

With the cluster ready, Section II explains the two FileBox versions and their fixes.

## II. Choosing or writing a vulnerable application

FileBox takes file uploads, lists and downloads files, opens ZIP archives, and serves `/healthz` and `/version`. The source and manifests are in the application repository linked above.

There are two versions of the same app. `filebox:vuln` and `filebox:safe` are the images, and `demo-vuln` and `demo-safe` are the Deployments in Kubernetes.

- `demo-vuln` uses Alpine Linux and `golang.org/x/text v0.3.5`, an old package that gives image scanners a stable target. The app does not check upload or download paths, and ZIP files, uploads and the HTTP server have no size or time limits.
- `demo-safe` uses a `scratch` image with only the Go standard library. It checks upload, download and archive paths, rejects symbolic links in archives, limits upload size, archive size and file count, adds HTTP timeouts, and removes byte range support. Its Kubernetes Deployment also sets CPU and memory requests and limits.

The images differ in more than one way, because a smaller base image can have fewer packages and fewer findings. For this reason, the comparison uses packages and versions, not only totals.

The `/version` handler uses the old `x/text` package, which keeps the package in the image so scanners can find it. The language value is fixed and an HTTP client cannot change it.

See [`demo-vuln/Dockerfile`](demo-vuln/Dockerfile), [`demo-safe/Dockerfile`](demo-safe/Dockerfile) and [`k8s/`](k8s/).

### Application tests

The HTTP suite has 10 tests that check health, version, upload, list, download, ZIP extract, bad names, HTTP methods and the upload size limit. A Go test checks that upload, download and ZIP paths stay inside the right folder, and the tests run in Docker Compose. See [`tests/README.md`](tests/README.md).

## III. Running the selected tools for automated testing

### Static image and SBOM scans

Syft 1.57.2 builds the package list, and Grype 0.122.1 reads the Syft SBOM and writes the results. The saved static set is in [`reports/static-LkOepYGv/`](reports/static-LkOepYGv/), and the table shows the results.

| Scan | `filebox:vuln` | `filebox:safe` |
| --- | ---: | ---: |
| Syft artifacts | 19 | 2 |
| Grype matches | 13 High | 0 |

The 13 High rows for `filebox:vuln` are for 7 different vulnerabilities, with four in `golang.org/x/text v0.3.5` and three in BusyBox. One BusyBox warning appears under three package names, `busybox`, `busybox-binsh` and `ssl_client`, so 13 rows are not 13 different problems. The safe image has no matches.

### Direct Trivy check

A direct Trivy 0.77.0 scan ran on 18 December 2026 on rebuilt local images, using Docker and the database at that time. The JSON files are [`trivy-vuln.json`](reports/direct-trivy-20261218/trivy-vuln.json) and [`trivy-safe.json`](reports/direct-trivy-20261218/trivy-safe.json). It found 16 package findings for `filebox:vuln`, with 7 High rows, 6 Medium rows and 3 Low rows, and the High rows are for 5 different CVEs. The safe image had no findings. This run used new image IDs, so its totals stay separate from the saved static set.

### Trivy Operator

Trivy Operator made `VulnerabilityReport` and `ConfigAuditReport` objects for the running workloads. The saved retest reports are below.

| Image | Critical | High | Medium | Low | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| `filebox:safe` | 0 | 0 | 0 | 0 | 8 |
| `filebox:vuln` | 0 | 2 | 0 | 0 | 13 |

The saved reports are [`operator-vulnerabilityreports.yaml`](reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml) and [`operator-configauditreports.yaml`](reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml).

The table counts rows, not different CVEs. The vulnerable workload has 15 rows for 11 CVEs, and the safe workload has 8 rows for 6. Both reports share 8 rows in `golang.org/x/net` and `stdlib`. The scan job can include the Trivy binary, and the export has no target paths, so not all shared rows are from FileBox. Only the vulnerable workload has four `golang.org/x/text` rows, two of them High findings, and one BusyBox warning also appears under three package names.

The configuration report has four Low findings for the vulnerable ReplicaSet, which is the running copy of the Deployment. All four are for missing CPU and memory requests and limits, and the safe ReplicaSet has none.

### Kubescape

Kubescape checks Kubernetes settings rather than packages. The saved scan uses the NSA framework in [`kubescape-nsa.json`](reports/static-LkOepYGv/kubescape-nsa.json), and both Deployments failed the CPU limit control C-0270 and the memory limit control C-0271. The same scan has Medium findings about cluster admin roles in the kind cluster. A later retest in [`cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json) shows both controls pass for `demo-safe` and fail for `demo-vuln` after the resource change. The limits restrict CPU and memory, but the retest does not measure behavior under many uploads at the same time.

### Falco runtime detection

Falco watches running processes instead of files, and it made one runtime event for the `demo-vuln` Pod when a shell started with a terminal attached. The event is saved in [`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl) with rule `Terminal shell in container`, priority `Notice`, process `sh`, executable `/bin/busybox`, user ID `65532`, namespace `security-lab` and Pod `demo-vuln-89ff797c7-8wmfb`.

The user ID matches the FileBox container user, so the event shows a shell start inside the vulnerable container. It does not show if someone used a CVE, and Falco only reported the event without stopping the process. The safe `scratch` image has no `/bin/sh`.

## IV. Writing or using scripts to upload reports to the vulnerability management platform

The script [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py) scans both images with Syft, Grype and Trivy, while Falco and Kubescape come from saved reports. A normal run does these steps.

1. Find the exact local image IDs.
2. Make Syft JSON and CycloneDX SBOM files. CycloneDX is a common SBOM format.
3. Run Grype on the Syft SBOM and write JSON and CycloneDX results.
4. Run Trivy 0.77.0 in Docker on the same local image and write CycloneDX results.
5. Read the saved Falco JSONL export. Remove exact repeat events with a stable hash. Turn each event into one SARIF file.
6. Read the newest Kubescape NSA JSON report. Turn failed controls into one SARIF file.
7. Check the CycloneDX and SARIF files before import.
8. Upload the SBOM, Grype, Trivy, Falco and Kubescape reports to their SecObserve products.

Run this command for a new scan and upload:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 scripts/scan_secobserve.py --upload
```

The script asks for the SecObserve API token with hidden input and saves every input report and API reply in a local run folder with a time stamp. A complete run has a manifest file. To upload an old run without a new scan, run this:

```bash
python3 scripts/scan_secobserve.py \
  --upload-only <completed-run-directory>
```

Before the first request, the script checks the CycloneDX and SARIF files, and the upload stops if a file in a complete run is missing or a scan fails. For Falco, each event gets a stable SHA-256 ID, so exact repeats in one JSONL become one event while different events stay separate. The script has 17 tests that check where files go, repeat uploads, errors and the SARIF structure.

SecObserve cannot read Falco or Kubescape files directly here, so the script changes both to SARIF, a common JSON format for scanner results. The original Falco event and Kubescape control data stay in the result properties and message. The next section shows the uploaded reports in SecObserve.

## V. An alert on the vulnerability management platform from each integrated tool

SecObserve stores each imported result as an observation, and the screenshots below show observations from Grype, Trivy, Falco and Kubescape. Grype uses GHSA or GO IDs for Go findings, while Trivy uses CVE IDs, so one issue can have different IDs in different tools. Findings are grouped by warning and package so one issue is not counted several times. The screenshots show the first import, while the direct Trivy check in Section III is a later scan with new image IDs.

![Grype findings in SecObserve](screenshots/SecObserve_imported_reports.png)

*Figure 5. Grype findings for the FileBox-vuln product in SecObserve. All rows are High and Open.*

![Trivy findings in SecObserve](screenshots/SecObserve_trivy_reports.png)

*Figure 6. Trivy findings for the FileBox-vuln product in SecObserve. The scanner column shows trivy.*

![Grype and Trivy in one view](screenshots/SecObserve_trivy_grype.png)

*Figure 7. One SecObserve list shows findings from both Grype and Trivy for FileBox-vuln.*

![Open CVE detail](screenshots/SecObserve_CVE.png)

*Figure 8. Detail of one High Grype finding in SecObserve. The CVSS score is 7.5.*

Kubescape checks Deployment settings, and the import script turns failed controls into SARIF and sends them to the `FileBox-config` product with service `kubescape`. High and Critical map to High, Medium stays Medium and Low stays Low, while the original control data stays in the evidence. Figure 9 shows the first Kubescape scan with rows for both Deployments, and the retest in Section III shows `demo-safe` passes C-0270 and C-0271.

![Kubescape findings in SecObserve](screenshots/SecObserve_kubescape.png)

*Figure 9. Kubescape findings for the FileBox-config product in SecObserve. The list shows failed controls from the first scan.*

Falco is the runtime tool, and the same saved event from Section III now appears in SecObserve. The import script sends it to the `FileBox-runtime` product with service `falco`. Falco priority `Notice` maps to SARIF level `note`, which SecObserve shows as Low. The script makes this mapping, and it is not a CVSS score. The original priority stays in the evidence.

![Falco observation in SecObserve](screenshots/SecObserve_falco.png)

*Figure 10. The Falco event in SecObserve for the FileBox-runtime product. The event is Terminal shell in container.*

Syft supplies the SBOM and package data to Grype, but it does not make a separate vulnerability alert.

## VI. Difficulties faced

1. **`trivy: command not found`.** Trivy Operator does not install the Trivy CLI in the WSL shell, because Operator Jobs scan workloads inside the cluster. The local Trivy CLI is a separate install, so the script runs a set Trivy CLI image in Docker and scans the exact local image ID.
2. **Grype ran before Syft.** Grype said that `syft-vuln.json` and `syft-safe.json` were missing, so the right order is Syft SBOM first and then Grype with `sbom:<path>`.
3. **Namespace mix-up.** FileBox Pods are in `security-lab`, while the Trivy Operator Pod and scan Jobs are in `trivy-system`, so a query in the app namespace alone does not show the operator objects.
4. **SecObserve import formats.** CycloneDX works for image and SBOM scanners, but the saved Falco JSONL and Kubescape JSON are not native formats on this path, so the script turns them into SARIF and keeps the original data in the observation evidence.
5. **Kubescape table crash.** The Kubescape table output crashed on the first run, so the saved result uses the JSON control output, and the script checks the JSON before it treats the scan as complete.
6. **Shell variable error.** An empty `$run_dir` sent the `kubectl` output to the wrong path and caused `Permission denied`, so the lab guide now uses a new report folder for each run.

### Skills acquired

This work gave practice with tools that scan different things, and each tool needs a check of its input and setup before results are compared. The original event should stay next to converted data, and reports need a check before upload.

## VII. Conclusion, thoughts and judgement

The `demo-vuln` image had clear package findings in the saved scan set, while `demo-safe` had no Grype findings in the saved static set. Direct Trivy found 16 findings for `demo-vuln` and none for `demo-safe` in the 18 December check, and Trivy Operator found 2 High findings for the `demo-vuln` workload and 0 High findings for `demo-safe`. Kubescape showed that `demo-safe` passes the CPU and memory limit controls after the fix while `demo-vuln` still fails them. Falco found a shell start in the `demo-vuln` container, which is a runtime event that image scans cannot show.

The same Go dependency appears in the module file, the image package list, the Kubernetes report and the SecObserve dashboard, and one package change can cause several High observations in different tools.

### Limitations

A clean result from one scanner does not prove that an image has no risk, and the Trivy Operator reports still have Unknown counts. The kind cluster is a small learning setup, not a production cluster. The Falco to SARIF script only works on saved events and is not a live security feed, and FileBox still has no login, TLS or safe storage for files.

### Next steps

The next steps are to find which binary made the Unknown records and to measure CPU and memory use with many uploads at the same time. Falco events can also move from saved files to a live stream.
