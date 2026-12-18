# Container Vulnerability Scanning with Open-Source Tools

## Links

- Application repository: <https://github.com/Retr0-46/vulnerable-pod>
- Docker Hub image repository: **TODO: add the public Docker Hub URL for the `vuln` and `safe` tags**.
- Demo video: **TODO: add the final video URL**.
- Step-by-step demo guide: [`docs/DEMO.md`](docs/DEMO.md)

## Project goal and team roles

We built Vulnerable-Pod for a small study. We wanted to see what image scans show about a container. We also wanted to see what runtime monitoring can find in Kubernetes. FileBox is a small Go HTTP service. It takes file uploads. It lists and downloads files. It opens ZIP archives. It also serves `/healthz` and `/version`. One version keeps old code and old packages. The other version adds fixes. We compare packages, settings and process events.

| Name | Main role | Duties |
| --- | --- | --- |
| Mark Borodin | Application and scan data | Developed FileBox and collected scan reports and runtime logs. |
| Ruslan Ustinov | Trivy analysis | Analyzed the Trivy findings and their relevance to FileBox. |
| Arthur Aipov | Images, manifests and tests | Wrote the Dockerfiles, Kubernetes manifests and regression tests. |
| Andrei Rastopshin | SecObserve, report and demo | Set up SecObserve, products and API tokens. Imported the reports, checked the findings and took the screenshots. Wrote the final report and recorded the demo video. |

## I. Environment preparation

The lab ran on a Windows host. We ran Ubuntu in WSL2 and Docker Desktop for the containers. A kind cluster named `security-lab` was the isolated Kubernetes setup. The app objects ran in the `security-lab` namespace. Trivy Operator ran in `trivy-system`. Falco ran in `falco`. SecObserve ran in a separate Docker Compose stack.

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

The saved static report set used Kubescape 4.0.21, Syft 1.57.2 and Grype 0.122.1. The report upload script from Section IV uses Trivy 0.77.0 in Docker. The saved image records are in [`images.json`](reports/static-LkOepYGv/images.json).

### Setup evidence

This section shows the lab setup. We made the kind cluster first. Then we deployed the two FileBox versions and the scanners. The figures follow this order. FileBox has two versions, `demo-safe` and `demo-vuln`. Section II explains them.

![kind cluster creation](screenshots/create_kb_cluster.png)

*Figure 1. The security-lab kind cluster is ready after creation.*

![FileBox Pods and resource settings](screenshots/created_filebox_pods.png)

*Figure 2. Resource settings of the two FileBox Deployments in the security-lab namespace.*

![FileBox and Trivy Operator Pods](screenshots/trivy_vuln_safe_pods.png)

*Figure 3. The FileBox Pods and the Trivy Operator Pod are running in the cluster.*

![Falco install](screenshots/falco.png)

*Figure 4. The Falco Pod is installed and ready in the falco namespace.*

The cluster is ready. Section II explains the two FileBox versions and their fixes.

## II. Choosing or writing a vulnerable application

FileBox takes file uploads. It lists and downloads files. It opens ZIP archives. It also serves `/healthz` and `/version`. The source and manifests are in the application repository linked above.

`filebox:vuln` and `filebox:safe` are the images. `demo-vuln` and `demo-safe` are the Deployments in Kubernetes.

There are two versions of the same app.

- `demo-vuln` uses Alpine Linux and `golang.org/x/text v0.3.5`. The old package gives the image scanners a stable target. The app does not check upload and download paths. ZIP files have no size or file count limit. Uploads have no total size limit. The HTTP server has no timeouts.
- `demo-safe` uses a `scratch` image and only the Go standard library. It checks upload, download and archive paths. It rejects symbolic links in archives. It limits upload size, archive size and file count. It adds HTTP timeouts and removes byte range support. The Kubernetes Deployment also sets CPU and memory requests and limits.

The images differ in more than one way. A smaller base image can have fewer packages and fewer findings. So we compare packages and versions, not just totals.

The `/version` handler uses the old `x/text` package. This keeps the package in the image so scanners can find it. The language value is fixed. An HTTP client cannot change it.

See [`demo-vuln/Dockerfile`](demo-vuln/Dockerfile), [`demo-safe/Dockerfile`](demo-safe/Dockerfile) and [`k8s/`](k8s/).

### Application tests

The HTTP suite has 10 tests. They check health, version, upload, list, download, ZIP extract, bad names, HTTP methods and the upload size limit. A Go test checks that upload, download and ZIP paths stay inside the right folder. The tests run in Docker Compose. See [`tests/README.md`](tests/README.md).

## III. Running the selected tools for automated testing

### Static image and SBOM scans

Syft 1.57.2 builds the package list. Grype 0.122.1 reads the Syft SBOM and writes the results. The saved static set is in [`reports/static-LkOepYGv/`](reports/static-LkOepYGv/). The table shows the results.

| Scan | `filebox:vuln` | `filebox:safe` |
| --- | ---: | ---: |
| Syft artifacts | 19 | 2 |
| Grype matches | 13 High | 0 |

The 13 High rows for `filebox:vuln` are for 7 different vulnerabilities. Four are in `golang.org/x/text v0.3.5` and three are in BusyBox. One BusyBox warning appears under three package names: `busybox`, `busybox-binsh` and `ssl_client`. So 13 rows are not 13 different problems. The safe image has no matches.

### Direct Trivy check

A direct Trivy 0.77.0 scan ran on 18 December 2026 on rebuilt local images. It used Docker and the database at that time. The JSON files are [`trivy-vuln.json`](reports/direct-trivy-20261218/trivy-vuln.json) and [`trivy-safe.json`](reports/direct-trivy-20261218/trivy-safe.json). It found 16 package findings for `filebox:vuln`. There were 7 High rows, 6 Medium rows and 3 Low rows. The High rows are for 5 different CVEs. The safe image had no findings. This run used new image IDs. Its totals stay separate from the saved static set.

### Trivy Operator

Trivy Operator made `VulnerabilityReport` and `ConfigAuditReport` objects for the running workloads. The saved retest reports are below.

| Image | Critical | High | Medium | Low | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| `filebox:safe` | 0 | 0 | 0 | 0 | 8 |
| `filebox:vuln` | 0 | 2 | 0 | 0 | 13 |

The saved reports are [`operator-vulnerabilityreports.yaml`](reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml) and [`operator-configauditreports.yaml`](reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml).

The table counts rows, not different CVEs. The vulnerable workload has 15 rows for 11 CVEs. The safe workload has 8 rows for 6. Both reports share 8 rows in `golang.org/x/net` and `stdlib`. The scan job can include the Trivy binary. The export has no target paths. So we cannot say that all shared rows come from FileBox. Only the vulnerable workload has four `golang.org/x/text` rows. Two of them are High findings. One BusyBox warning also appears under three package names.

The configuration report has four Low findings for the vulnerable ReplicaSet, which is the running copy of the Deployment. The findings are for missing CPU and memory requests and limits. The safe ReplicaSet has none.

### Kubescape

Kubescape checks Kubernetes settings, not packages. The saved Kubescape scan uses the NSA framework. The file is [`kubescape-nsa.json`](reports/static-LkOepYGv/kubescape-nsa.json). Both Deployments failed the CPU limit control C-0270 and the memory limit control C-0271. The same scan has Medium findings about cluster admin roles in the kind cluster. A later retest is in [`cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json). Both controls pass for `demo-safe` and fail for `demo-vuln` after the resource change. The limits restrict CPU and memory. The retest does not measure behavior under many uploads at the same time.

### Falco runtime detection

Falco watches running processes instead of files. Falco made one runtime event for the `demo-vuln` Pod when a shell started with a terminal attached. The event is saved in [`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl). It has rule `Terminal shell in container`, priority `Notice`, process `sh`, executable `/bin/busybox`, user ID `65532`, namespace `security-lab` and Pod `demo-vuln-89ff797c7-8wmfb`.

The user ID matches the FileBox container user. The event shows a shell start. We cannot tell from it if someone used a CVE. Falco only reported the event. It did not stop the process. The safe `scratch` image has no `/bin/sh`.

## IV. Writing or using scripts to upload reports to the vulnerability management platform

The script is [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py). Syft, Grype and Trivy scan both images. Falco and Kubescape come from saved reports. A normal run does these steps.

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

The script asks for the SecObserve API token with hidden input. It saves every input report and API reply in a local run folder with a time stamp. A complete run has a manifest file. To upload an old run without a new scan, run this:

```bash
python3 scripts/scan_secobserve.py \
  --upload-only <completed-run-directory>
```

Before the first request, the script checks the CycloneDX and SARIF files. If a file in a complete run is missing, or a scan fails, the upload stops. For Falco, each event gets a stable SHA-256 ID. Exact repeats in one JSONL become one event. Different events stay separate. The script has 17 tests. They check where files go, repeat uploads, errors and the SARIF structure.

SecObserve cannot read Falco or Kubescape files directly here. So the script changes both to SARIF. SARIF is a common JSON format for scanner results. The original Falco event and Kubescape control data stay in the result properties and message. The next section shows the uploaded reports in SecObserve.

## V. An alert on the vulnerability management platform from each integrated tool

SecObserve stores each imported result as an observation. It has observations from Grype, Trivy, Falco and Kubescape. The screenshots below show them.

Grype uses GHSA or GO IDs for Go findings. Trivy uses CVE IDs. One issue can have different IDs in different tools. We group findings by warning and package so we do not count one issue several times.

The screenshots show the first import. The direct Trivy check in Section III is a later scan with new image IDs.

![Grype findings in SecObserve](screenshots/SecObserve_imported_reports.png)

*Figure 5. Grype findings for the FileBox-vuln product in SecObserve. All rows are High and Open.*

![Trivy findings in SecObserve](screenshots/SecObserve_trivy_reports.png)

*Figure 6. Trivy findings for the FileBox-vuln product in SecObserve. The scanner column shows trivy.*

![Grype and Trivy in one view](screenshots/SecObserve_trivy_grype.png)

*Figure 7. One SecObserve list shows findings from both Grype and Trivy for FileBox-vuln.*

![Open CVE detail](screenshots/SecObserve_CVE.png)

*Figure 8. Detail of one High Grype finding in SecObserve. The CVSS score is 7.5.*

Kubescape checks Deployment settings. The import script turns failed Kubescape controls into SARIF and sends them to the `FileBox-config` product with service `kubescape`. We map High and Critical to High. Medium stays Medium. Low stays Low. The original control data stays in the evidence. Figure 9 shows the first Kubescape scan. It has rows for both Deployments. The retest in Section III shows `demo-safe` passes C-0270 and C-0271.

![Kubescape findings in SecObserve](screenshots/SecObserve_kubescape.png)

*Figure 9. Kubescape findings for the FileBox-config product in SecObserve. The list shows failed controls from the first scan.*

Falco is the runtime tool. The same saved event from Section III now appears in SecObserve. The import script sends it to the `FileBox-runtime` product with service `falco`. Falco priority `Notice` maps to SARIF level `note`. SecObserve shows this level as Low. Our script makes this mapping. It is not a CVSS score. The original priority stays in the evidence.

![Falco observation in SecObserve](screenshots/SecObserve_falco.png)

*Figure 10. The Falco event in SecObserve for the FileBox-runtime product. The event is Terminal shell in container.*

Syft supplies the SBOM and package data to Grype. It does not make a separate vulnerability alert.

## VI. Difficulties faced

1. **`trivy: command not found`.** Trivy Operator does not install the Trivy CLI in the WSL shell. Operator Jobs scan workloads in the cluster. We had to install the local Trivy CLI separately. The script solves this. It runs a set Trivy CLI image in Docker and scans the exact local image ID.
2. **Grype ran before Syft.** Grype said that `syft-vuln.json` and `syft-safe.json` were missing. The right order is Syft SBOM first, then Grype with `sbom:<path>`.
3. **Namespace mix-up.** FileBox Pods are in `security-lab`. The Trivy Operator Pod and scan Jobs are in `trivy-system`. A query in the app namespace alone does not show the operator objects.
4. **SecObserve import formats.** CycloneDX works for image and SBOM scanners. The saved Falco JSONL and Kubescape JSON are not native formats on this path. The script turns them into SARIF and keeps the original data in the observation evidence.
5. **Kubescape table crash.** The Kubescape table output crashed on the first run. The saved result uses the JSON control output. The script checks the JSON before it treats the scan as complete.
6. **Shell variable error.** An empty `$run_dir` sent the `kubectl` output to the wrong path. This caused `Permission denied`. The lab guide now uses a new report folder for each run.

### Skills acquired

We learned to compare tools that scan different things. We learned to check the input and setup of each tool before we compare results. We also learned to keep the original event next to converted data and to check reports before upload.

## VII. Conclusion, thoughts and judgement

The `demo-vuln` image had clear package findings in the saved scan set. The `demo-safe` image had no Grype findings in the saved static set. Direct Trivy found 16 findings for `demo-vuln` and none for `demo-safe` in the 18 December check. Trivy Operator found 2 High findings for the `demo-vuln` workload and 0 High findings for `demo-safe`. Kubescape showed that `demo-safe` passes the CPU and memory limit controls after the fix. `demo-vuln` still fails them. Falco found a shell start in the `demo-vuln` container. Image scans cannot show this kind of runtime event.

We can follow the same Go dependency from the module file to the image package list, the Kubernetes report and the SecObserve dashboard. One package change can cause several High observations in different tools.

### Limitations

A clean result from one scanner does not prove that an image has no risk. The Trivy Operator reports still have Unknown counts. The kind cluster is a small learning setup, not a production cluster. Our Falco to SARIF script only works on saved events. It is not a live security feed. FileBox still has no login, TLS or safe storage for files.

### Next steps

Next, we want to find which binary made the Unknown records. We want to measure CPU and memory use with many uploads at the same time. We also want to import Falco events as a live stream, not only from saved files.
