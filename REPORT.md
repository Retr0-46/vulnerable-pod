# Runtime Container Vulnerability Scanning: From Static Image Checks to Continuous SOC-Ready Detection with Open-Source Tools

## Links

- Application repository: <https://github.com/Retr0-46/vulnerable-pod>
- Docker Hub image repository: **TODO: add the public Docker Hub URL for the `vuln` and `safe` tags**.
- Proof-of-concept demo video: **TODO: add the final video URL**.
- Step-by-step lab guide: [`docs/DEMO.md`](docs/DEMO.md)

## Project goal

We built Vulnerable-Pod to study what image scans show about a container and what runtime monitoring adds in Kubernetes. FileBox is a small Go HTTP service. It uploads, lists and downloads files and extracts ZIP archives. Both versions answer `ok` on `/healthz`. One version keeps old code and old packages. The other adds fixes. We compare package findings, workload settings and process events.

## I. Environment preparation

The lab ran on a Windows host. Ubuntu in WSL2 and Docker Desktop gave the container runtime. A kind cluster named `kind-security-lab` was the isolated Kubernetes setup. The app objects ran in namespace `security-lab`. Trivy Operator ran in `trivy-system`. Falco ran in namespace `falco`. SecObserve ran in a separate Docker Compose stack.

| Tool | Job | Where it ran |
| --- | --- | --- |
| kind, kubectl, Docker | Cluster and image control | WSL2 and Docker Desktop |
| Trivy Operator | Continuous vulnerability and config reports for Kubernetes workloads | `trivy-system` namespace |
| Falco | Runtime system call detection | Kubernetes cluster |
| Kubescape | Kubernetes control and workload config checks | WSL2 CLI |
| Syft | Software Bill of Materials (SBOM) generation | WSL2 CLI |
| Grype | Vulnerability match against the Syft SBOM | WSL2 CLI |
| Trivy CLI | Direct image vulnerability scan | Docker container via the Docker socket |
| SecObserve | Finding collection and triage | Docker Compose |

The saved static report set used Kubescape 4.0.21, Syft 1.57.2 and Grype 0.122.1. The upload script runs Trivy 0.77.0 in Docker. The saved image records are in [`images.json`](reports/static-LkOepYGv/images.json). Their IDs begin with `16ca8409` for `filebox:vuln` and `13f0ded9` for `filebox:safe`.

### Team roles

| Name | Main role | Duties |
| --- | --- | --- |
| Mark Borodin | Application and scan data | Developed FileBox and collected scan reports and runtime logs. |
| Ruslan Ustinov | Trivy analysis | Analyzed the Trivy findings and their relevance to FileBox. |
| Arthur Aipov | Images, manifests and tests | Wrote the Dockerfiles, Kubernetes manifests and regression tests. |
| Andrei Rastopshin | SecObserve, report and demo | Set up SecObserve, products and API tokens. Imported the reports, checked the findings and took the screenshots. Wrote the final report and recorded the demo video. |

### Setup evidence

![kind cluster creation](screenshots/create_kb_cluster.png)

*Figure 1. The `kind create cluster --name security-lab --wait 180s` command creates the cluster. The control plane becomes ready in 14 seconds.*

![FileBox Pods and resource settings](screenshots/created_filebox_pods.png)

*Figure 2. The two FileBox Deployments show their resource settings. `demo-safe` has CPU and memory requests and limits. `demo-vuln` has none.*

![FileBox and Trivy Operator Pods](screenshots/trivy_vuln_safe_pods.png)

*Figure 3. Both FileBox Pods and the Trivy Operator Pod are running in their namespaces.*

![Falco install](screenshots/falco.png)

*Figure 4. The Falco DaemonSet is rolled out. The Falco Pod is ready with two containers.*

## II. Choosing or writing a vulnerable application

FileBox is a small Go HTTP service. It takes file uploads, lists saved files, downloads files, unpacks ZIP archives and serves `/healthz` and `/version`. The source and manifests are in the application repository linked above.

There are two versions of the same app:

- `demo-vuln` uses Alpine Linux and `golang.org/x/text v0.3.5`. The old module gives the image scanners a stable target. The handlers trust upload and download paths. ZIP extraction has no size or entry limit. Uploads have no full request limit. The HTTP server has no explicit timeouts.
- `demo-safe` uses a `scratch` image and only the Go standard library. It checks upload, download and archive paths. It rejects symbolic links in archives. It limits an upload to 50 MiB and an archive to 1000 entries, 25 MiB per file and 100 MiB in total. It adds HTTP server timeouts and removes byte range support. The Kubernetes Deployment also sets CPU and memory requests and limits.

The images differ in more than one way. A smaller base image can contain fewer packages and show fewer findings. For this reason we compare components and versions, not only totals.

The `/version` handler calls `language.Parse("en")` in the vulnerable build. This keeps the module in the binary. The language tag is fixed, so an HTTP client cannot control it. The package gives the scanners a clear test target, not an exploit path.

See [`demo-vuln/Dockerfile`](demo-vuln/Dockerfile), [`demo-safe/Dockerfile`](demo-safe/Dockerfile) and [`k8s/`](k8s/).

### Application tests

The HTTP suite has 10 tests. They check health, version, upload, list, download, ZIP extract, bad names, size limits and method checks. A Go test checks upload, download and ZIP path containment. The full suite runs in Docker Compose. See [`tests/README.md`](tests/README.md).

## III. Running the selected tools for automated testing

### Static image and SBOM scans

Syft 1.57.2 builds the component list. Grype 0.122.1 reads the Syft JSON SBOM and writes JSON and CycloneDX results. The saved static set is in [`reports/static-LkOepYGv/`](reports/static-LkOepYGv/).

| Scan | `filebox:vuln` | `filebox:safe` |
| --- | ---: | ---: |
| Syft artifacts | 19 | 2 |
| Grype matches | 13 High | 0 |

The 13 High rows for `filebox:vuln` map to 7 unique vulnerabilities. Four are in `golang.org/x/text v0.3.5` and three are in BusyBox. Grype maps each BusyBox advisory to `busybox`, `busybox-binsh` and `ssl_client`, so rows and unique advisories differ. The safe image report has no matches.

### Direct Trivy check

A direct Trivy 0.77.0 scan ran on 18 December 2026 on rebuilt local images. It used Docker and the vulnerability database at that time. The JSON files are [`trivy-vuln.json`](reports/direct-trivy-20261218/trivy-vuln.json) and [`trivy-safe.json`](reports/direct-trivy-20261218/trivy-safe.json). It found 16 package findings for `filebox:vuln`: 7 High rows, 6 Medium rows and 3 Low rows. The High rows map to 5 unique CVEs. The safe image had no findings. This run used new image IDs, so its totals stay separate from the saved static set.

### Trivy Operator

Trivy Operator made `VulnerabilityReport` and `ConfigAuditReport` objects for the running workloads. The saved retest reports show:

| Image | Critical | High | Medium | Low | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| `filebox:safe` | 0 | 0 | 0 | 0 | 8 |
| `filebox:vuln` | 0 | 2 | 0 | 0 | 13 |

The saved reports are [`operator-vulnerabilityreports.yaml`](reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml) and [`operator-configauditreports.yaml`](reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml).

The operator reports records, not unique CVEs. The vulnerable workload has 15 records for 11 unique CVEs. The safe workload has 8 records for 6. Both reports share 8 records in `golang.org/x/net` and `stdlib`. The scan job contains the Trivy binary and the export has no target paths, so these shared records cannot be attributed to FileBox alone. Only the vulnerable workload has four `golang.org/x/text` records, including the two High findings. One BusyBox advisory also appears under three package names.

The configuration report has four Low findings for the vulnerable ReplicaSet for missing CPU and memory requests and limits. The safe ReplicaSet has none.

### Kubescape

The first NSA scan is in [`kubescape-nsa.json`](reports/static-LkOepYGv/kubescape-nsa.json). Both Deployments failed the CPU limit control C-0270 and the memory limit control C-0271. A focused retest is in [`cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json). Both controls pass for `demo-safe` and fail for `demo-vuln` after the resource change. The limits restrict CPU and memory, but the retest does not measure behavior under concurrent uploads.

The upload script also reads the Kubescape JSON report. It turns each failed control into a SARIF result with the resource ID and the original control data. It sends this file to SecObserve product `FileBox-config` with service `kubescape`.

### Falco runtime detection

Falco made one runtime event for the `demo-vuln` Pod when a shell started with a terminal attached. The event is saved in [`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl). It has rule `Terminal shell in container`, priority `Notice`, process `sh`, executable `/bin/busybox`, user ID `65532`, namespace `security-lab` and Pod `demo-vuln-89ff797c7-8wmfb`.

The user ID matches the FileBox container user. The event shows that a shell started. It does not show that a CVE was used, and Falco did not block the process. The safe `scratch` image has no `/bin/sh`.

## IV. Writing or using scripts to upload reports to the vulnerability management platform

The script is [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py). A normal run does these steps for both images:

1. Find the exact local image digests.
2. Make Syft JSON and CycloneDX SBOM files.
3. Run Grype on the Syft SBOM and write JSON and CycloneDX results.
4. Run Trivy 0.77.0 in Docker on the same local image and write CycloneDX results.
5. Read the saved Falco JSONL export. Remove exact repeats with a stable hash. Turn each event into one SARIF file.
6. Read the newest Kubescape JSON report. Turn failed controls into one SARIF file.
7. Check the CycloneDX and SARIF files before import.
8. Upload the SBOM, Grype, Trivy, Falco and Kubescape reports to their SecObserve products.

The command for a new scan and upload is:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 scripts/scan_secobserve.py --upload
```

The script asks for the SecObserve API token with hidden input. It saves every input report and API reply in a local run folder with a time stamp. A complete run has a manifest file. To upload an old run without a new scan, use:

```bash
python3 scripts/scan_secobserve.py \
  --upload-only <completed-run-directory>
```

Before the first request, the script checks the CycloneDX and SARIF files. If a required file is missing or a scan fails, the upload stops. For Falco, each event gets a stable SHA-256 identifier. Exact repeats in one JSONL collapse, and distinct events stay separate. The script has 17 tests. They use a local HTTP server to check product routing, repeated uploads, error handling and SARIF structure.

SecObserve has no native Falco or Kubescape parser on this path, so the script converts both to SARIF. The original Falco event and Kubescape control data stay in the result properties and message.

## V. An alert on the vulnerability management platform from each integrated tool

SecObserve contains observations from the Grype, Trivy, Falco and Kubescape import paths. The screenshots below show the observations in SecObserve.

![Grype findings in SecObserve](screenshots/SecObserve_imported_reports.png)

*Figure 5. Grype observations in SecObserve for `FileBox-vuln`. The table shows High and Open findings, including `golang.org/x/text:v0.3.5` and BusyBox packages.*

![Trivy findings in SecObserve](screenshots/SecObserve_trivy_reports.png)

*Figure 6. Trivy observations in SecObserve for `FileBox-vuln` with scanner `trivy`. The visible rows are High and Open.*

![Grype and Trivy in one view](screenshots/SecObserve_trivy_grype.png)

*Figure 7. Grype and Trivy observations in one SecObserve list. Both scanner names appear in the table.*

![Open CVE detail](screenshots/SecObserve_CVE.png)

*Figure 8. CVE detail in SecObserve for `GHSA-69ch-w2m2-3vjp` in `golang.org/x/text v0.3.5`. The observation is High and Open, with CycloneDX parser, Grype 0.122.1 and CVSS 7.5.*

The same advisory can appear under several packages and both image scanners. Grype uses GHSA or GO identifiers for some Go findings. Trivy uses CVE identifiers. Grouping by advisory and component avoids counting one issue several times.

The Falco event is saved in [`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl). The import script turns each event into SARIF and sends it to product `FileBox-runtime` with service `falco`. Falco priority `Notice` maps to SARIF level `note`, which SecObserve shows as Low. This mapping is a rule of the adapter, not a CVSS score. The original priority stays in the evidence.

![Falco observation in SecObserve](screenshots/SecObserve_falco.png)

*Figure 9. Falco observation in SecObserve for product `FileBox-runtime` and service `falco`. The event is `Terminal shell in container` with Low severity and Open status.*

The import script turns failed Kubescape controls into SARIF and sends them to product `FileBox-config` with service `kubescape`. High and Critical map to High. Medium maps to Medium. Low maps to Low. The original control data stays in the evidence.

![Kubescape findings in SecObserve](screenshots/SecObserve_kubescape.png)

*Figure 10. Kubescape findings in SecObserve for product `FileBox-config` and service `kubescape`. The table shows failed controls C-0270, C-0271, C-0002 and C-0035.*

Syft supplies the SBOM and component data to Grype. It does not make a separate vulnerability alert.

## VI. Difficulties faced

1. **`trivy: command not found`.** Trivy Operator does not install the Trivy CLI in the WSL shell. Operator Jobs scan workloads in the cluster. The local command is a separate install. The script fixed this by running the fixed Trivy CLI image in Docker and scanning the exact local image digest.
2. **Grype ran before Syft.** Grype said that `syft-vuln.json` and `syft-safe.json` were missing. The right order is Syft SBOM first, then Grype with `sbom:<path>`.
3. **Namespace mix-up.** FileBox Pods are in `security-lab`. The Trivy Operator Pod and scan Jobs are in `trivy-system`. A query in the app namespace alone does not show the operator objects.
4. **SecObserve import formats.** CycloneDX works for image and SBOM scanners. The saved Falco JSONL and Kubescape JSON are not native formats on this import path. The script turns them into SARIF and keeps the original data in the observation evidence.
5. **Kubescape table crash.** The Kubescape table output crashed on the first run. The saved result uses the JSON control output. The script checks the JSON before it treats the scan as complete.
6. **Shell variable error.** An empty `$run_dir` sent the `kubectl` output to `/operator-vulnerabilityreports.yaml` and caused `Permission denied`. The lab guide now uses clear report folders with time stamps.
7. **Different scanner counts.** Grype, direct Trivy and Trivy Operator use different databases, parsers, scan scopes and times. Compare findings by image, severity, component and report time.

### Skills acquired

The work gave us practice with container scanners, Kubernetes reports and SARIF adapters. We learned to check the input and execution environment of each tool before comparing output. We also learned to keep the original event next to converted data and to check reports before upload.

## VII. Conclusion, thoughts and judgement

The weak FileBox image gave repeatable package findings. The safe image had no Grype findings in the saved static set. Direct Trivy found 16 findings for the weak image and none for the safe image in the 18 December check. Trivy Operator found 2 High issues in the weak workload and 0 High issues in the safe workload. Kubescape showed that the safe Deployment passes the CPU and memory limit controls, while the weak Deployment fails them. Falco found a shell start in the weak container, which is a runtime signal that image scans cannot give.

The same Go dependency can be followed from the module file to the image inventory, the Kubernetes report and the SecObserve dashboard. Matching the advisory across tools explained why several High observations could come from one dependency change.

### Limitations

A clean result from one scanner does not prove that an image has no risk. The Trivy Operator reports still contain Unknown counts. The kind cluster is a small learning setup, not a production cluster. The Falco to SARIF path is an adapter for saved events, not a continuous SOC or SIEM stream. FileBox still has no authentication, TLS or protected persistent storage.

### Next steps

Next steps are to publish sanitized scan outputs and API responses, identify which binary produced the remaining Unknown records, measure CPU and memory use under concurrent load, and move the Falco import from saved batches to a continuous stream.
