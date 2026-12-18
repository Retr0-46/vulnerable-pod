# Runtime Container Vulnerability Scanning: From Static Image Checks to Continuous SOC-Ready Detection with Open-Source Tools

## Links

- Application repository: <https://github.com/Retr0-46/vulnerable-pod>
- Docker Hub image repository: **TODO: add the public Docker Hub URL for the `vuln` and `safe` tags**.
- Proof-of-concept demo video: **TODO: add the final video URL**.

## Project goal

This project shows a container security flow in a small Kubernetes cluster. A
weak FileBox image runs next to a fixed image. Image scanners find weak
packages. Kubernetes tools check the workload config. Falco finds a shell start
event at runtime. SecObserve collects the imported findings in one place. The
two images show the effect of the fixes.

## I. Environment preparation

The lab ran on a Windows host. Ubuntu in WSL2 and Docker Desktop gave the
container runtime. A kind cluster named `kind-security-lab` was the isolated
Kubernetes setup. The app objects ran in namespace `security-lab`. Trivy
Operator ran in `trivy-system`. Falco ran in namespace `falco`. SecObserve ran
in a separate Docker Compose stack.

The tools had these jobs:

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

The saved tool versions in the static report set were Kubescape 4.0.21, Syft
1.57.2 and Grype 0.122.1. The upload script uses Trivy 0.77.0 in Docker. The
saved image records are in
[`images.json`](reports/static-LkOepYGv/images.json). The saved image IDs are
`sha256:16ca84092a8a9ee97daf6f729d13e16bdd6006c232e70be22626716b835fa57d`
for `filebox:vuln` and
`sha256:13f0ded92d1e86b16989b7581d6c8bed9cd235ab4235484234b575179c4c7bcc`
for `filebox:safe`.

### Team roles

The team had four members. Each member had a clear part of the work.

| Member | Main role | Duties |
| --- | --- | --- |
| Member 1 | Cluster and tool setup | Set up WSL2 and Docker. Make the kind cluster. Apply the Kubernetes manifests. Install Trivy Operator and Falco with Helm. Check that the Pods and namespaces are ready. |
| Member 2 | App and fixes | Write the two FileBox versions. Add the path checks, input limits and server timeouts to the safe version. Set the safe CPU and memory requests and limits. Write the Dockerfiles and app tests. |
| Member 3 | Scanners and automation | Run Kubescape, Syft, Grype and direct Trivy scans. Save the reports. Write the upload script. Convert Falco and Kubescape data to SARIF. Add the script tests. |
| Member 4 | SecObserve, report and demo | Set up SecObserve, products and API tokens. Import the reports and check the findings. Take the screenshots. Write the final report. Record the demo video and collect the links. |

### Setup evidence

The setup is shown in these screenshots:

- [kind cluster creation](screenshots/create_kb_cluster.png)
- [FileBox Pods and resource settings](screenshots/created_filebox_pods.png)
- [FileBox and Trivy Operator Pods](<screenshots/trivy_vuln_safe pods.png>)
- [Falco install](screenshots/falco.png)

The full demo command list is in [`docs/DEMO.md`](docs/DEMO.md).

## II. Choosing or writing a vulnerable application

The app is a small Go HTTP service called FileBox. It takes file uploads,
lists saved files, downloads files, unpacks ZIP archives and serves `/healthz`
and `/version`. The source and manifests are in the app repository linked
above.

There are two versions of the same app:

- `demo-vuln` uses `golang.org/x/text v0.3.5`. This is an old package chosen
  on purpose so the image scanners give stable findings. Its HTTP handlers
  also have weak file path and resource handling for the lab. It trusts
  upload and download paths. Its ZIP extract has no limit. Its upload and
  archive sizes have no limit. Its HTTP server has no timeouts.
- `demo-safe` removes the old `x/text` package and uses a `scratch` runtime
  image. It checks file and archive paths. It limits extract size and request
  size. It has the Kubernetes resource requests and limits that the config
  checks require.

Both versions run at the same time for comparison. The safe version changes
the package, the base image, the app checks and the Kubernetes resource policy.

See [`demo-vuln/Dockerfile`](demo-vuln/Dockerfile),
[`demo-safe/Dockerfile`](demo-safe/Dockerfile) and [`k8s/`](k8s/). The weak
Deployment has no CPU or memory requests and limits.
[`k8s/safe-deployment.yaml`](k8s/safe-deployment.yaml) sets them.

### Application tests

The HTTP suite has 10 tests. They check health, version, upload, list,
download, ZIP extract, bad names, size limits and method checks. A Go test
checks upload, download and ZIP path containment. The full suite runs in
Docker Compose. See [`tests/README.md`](tests/README.md).

## III. Running the selected tools for automated testing

### Static image and SBOM scans

Syft first makes a component list. Grype reads the Syft JSON SBOM and writes
JSON and CycloneDX reports. The saved static set is in
[`reports/static-LkOepYGv/`](reports/static-LkOepYGv/). It gave:

| Scan | `filebox:vuln` | `filebox:safe` |
| --- | ---: | ---: |
| Syft artifacts | 19 | 2 |
| Grype matches | 13 High | 0 |

The saved static Grype JSON has 13 High rows for `filebox:vuln`. The rows map
to 7 unique vulnerabilities. Counts can change between runs because scanners
use different databases, scan scopes and image IDs.

### Direct Trivy check

A direct Trivy 0.77.0 scan was run on 18 December 2026 on rebuilt local
images. It used Docker and the vulnerability database at that time. The JSON
files are [`trivy-vuln.json`](reports/direct-trivy-20261218/trivy-vuln.json)
and [`trivy-safe.json`](reports/direct-trivy-20261218/trivy-safe.json). It
found 16 package findings for `filebox:vuln`: 7 High rows, 6 Medium rows and
3 Low rows. The 7 High rows are 5 unique High CVEs. It found 0 findings for
`filebox:safe`.

This is a separate run from the saved static set. It used rebuilt images with
new image IDs. Do not add the counts from the two runs.

### Trivy Operator

Trivy Operator made `VulnerabilityReport` and `ConfigAuditReport` objects for
the running workloads. The saved retest reports show:

| Image | Critical | High | Medium | Low | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| `filebox:safe` | 0 | 0 | 0 | 0 | 8 |
| `filebox:vuln` | 0 | 2 | 0 | 0 | 13 |

The saved reports are
[`operator-vulnerabilityreports.yaml`](reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml)
and
[`operator-configauditreports.yaml`](reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml).
The weak Deployment has four Low config findings for missing CPU and memory
requests and limits. The safe Deployment has no such findings in the saved
retest report.

The table counts records, not unique CVEs. For `filebox:vuln`, 15 records map
to 11 unique CVEs. For `filebox:safe`, 8 records map to 6. The 8 records
shared by both images are in `golang.org/x/net` and `stdlib` from the scan
job. Only `filebox:vuln` has four `golang.org/x/text` records, including both
High findings. The export has no target paths, so the shared records cannot
be attributed to FileBox alone.

### Kubescape

Kubescape checked the cluster config. The first NSA report is in
[`kubescape-nsa.json`](reports/static-LkOepYGv/kubescape-nsa.json). In that
first report, both Deployments failed the CPU limit control C-0270 and the
memory limit control C-0271.

A focused retest of C-0270 and C-0271 is in
[`cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json). Both
controls pass for `demo-safe` and fail for `demo-vuln`. This shows the effect
of the new resource requests and limits in the safe Deployment.

The upload script also reads the Kubescape JSON report. It turns each failed
control into a SARIF result with the resource ID and the original control
data. It sends this file to SecObserve product `FileBox-config` with service
`kubescape`.

### Falco runtime detection

Falco made a runtime event for the `demo-vuln` Pod when a shell started in the
container with a terminal. The event is saved in
[`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl). It has rule
`Terminal shell in container`, priority `Notice`, process `sh`, executable
`/bin/busybox`, namespace `security-lab` and Pod
`demo-vuln-89ff797c7-8wmfb`. This shows shell process activity, not a CVE
exploit.

## IV. Writing or using scripts to upload reports to the vulnerability management platform

The script is [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py). A
normal run does these steps for both images:

1. Find the exact local image digests.
2. Make Syft JSON and CycloneDX SBOM files.
3. Run Grype on the Syft SBOM and write JSON and CycloneDX results.
4. Run Trivy 0.77.0 in Docker on the same local image and write CycloneDX
   results.
5. Read the saved Falco JSONL export. Remove exact repeats with a stable hash.
   Turn each event into one SARIF file.
6. Read the newest Kubescape JSON report. Turn failed controls into one SARIF
   file.
7. Check the CycloneDX and SARIF files before import.
8. Upload the SBOM, Grype, Trivy, Falco and Kubescape reports to their
   SecObserve products.

The command for a new scan and upload is:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 scripts/scan_secobserve.py --upload
```

The script asks for the SecObserve API token with hidden input. It saves every
input report and API reply in a local run folder with a time stamp. A complete
run has a manifest file. To upload an old run without a new scan, use:

```bash
python3 scripts/scan_secobserve.py \
  --upload-only <completed-run-directory>
```

The Falco and Kubescape converters are adapters. SecObserve has no direct
Falco or Kubescape parser on this path. SARIF keeps the original Falco
priority, event data and Kubescape control data in the result properties and
message. The script has 17 automated tests. They check SARIF structure and API
uploads to a local test server.

## V. An alert on the vulnerability management platform from each integrated tool

SecObserve has observations from the Grype, Trivy, Falco and Kubescape import
paths. These screenshots show the image findings:

- [Grype findings in SecObserve](screenshots/SecObserve_imported_reports.png)
  shows High observations for `FileBox-vuln`, such as
  `golang.org/x/text:v0.3.5` and BusyBox packages.
- [Trivy findings in SecObserve](screenshots/SecObserve_trivy_reports.png)
  shows High observations with scanner `trivy`.
- [Grype and Trivy in one view](screenshots/SecObserve_trivy_grype.png) shows
  both scanner names in the same SecObserve list.
- [Open CVE detail](screenshots/SecObserve_CVE.png) shows a High and Open
  `GHSA-69ch-w2m2-3vjp` observation for `golang.org/x/text v0.3.5`, CycloneDX
  parser, Grype 0.122.1, CVSS 7.5 and the component links.

Grype and Trivy can report the same advisory with different identifiers. Group
findings by advisory and component before counting.

The Falco event is saved in
[`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl). The import
script turns each event into SARIF and sends it to product `FileBox-runtime`
with service `falco`. Falco priority `Notice` maps to SARIF level `note`.
SecObserve shows this as Low. The original priority stays in the evidence.

The import script turns failed Kubescape controls into SARIF and sends them to
product `FileBox-config` with service `kubescape`. High and Critical map to
High. Medium maps to Medium. Low maps to Low. The original control data stays
in the evidence.

Syft supplies the SBOM and component data to Grype. It does not make a
separate vulnerability alert.

## VI. Difficulties faced

The work showed these real problems:

1. **`trivy: command not found`.** Trivy Operator does not install the Trivy
   CLI in the WSL shell. Operator Jobs scan workloads in the cluster. The
   local command is a separate install. The script fixed this by running the
   fixed Trivy CLI image in Docker and scanning the exact local image digest.
2. **Grype ran before Syft.** Grype said that `syft-vuln.json` and
   `syft-safe.json` were missing. The right order is Syft SBOM first, then
   Grype with `sbom:<path>`.
3. **Namespace mix-up.** FileBox Pods are in `security-lab`. The Trivy
   Operator Pod and scan Jobs are in `trivy-system`. A query in the app
   namespace alone does not show the operator objects.
4. **SecObserve import formats.** CycloneDX works for image and SBOM scanners.
   The saved Falco JSONL and Kubescape JSON are not native formats on this
   import path. The script turns them into SARIF and keeps the original data
   in the observation evidence.
5. **Kubescape table crash.** The Kubescape table printer hit a panic on the
   first run. The saved result uses the JSON control output. The script checks
   the JSON before it treats the scan as complete.
6. **Shell variable error.** An empty `$demo_dir` sent the `kubectl` output to
   `/operator-vulnerabilityreports.yaml` and caused `Permission denied`. The
   demo now uses clear report folders with time stamps.
7. **Different scanner counts.** Grype, direct Trivy and Trivy Operator use
   different databases, parsers, scan scopes and times. Compare findings by
   image, severity, component and report time. Do not expect the counts to be
   the same.

New skills: we learned to run scanners in Docker, compare findings by component
and advisory, keep the original event next to the converted SARIF file, and
check inputs before upload.

## VII. Conclusion, thoughts and judgement

The work shows the main steps of the task. The weak FileBox image gave
repeatable package findings. The safe image had no Grype findings in the
saved static set. Direct Trivy found 16 findings for the weak image and none
for the safe image in the 18 December check. Trivy Operator found 2 High
issues in the weak workload and 0 High issues in the safe workload. Kubescape
showed that the safe Deployment passes the CPU and memory limit controls,
while the weak Deployment fails them. Falco found a shell start in the weak
container. This is a runtime signal that image scans cannot give.

A clean result from one scanner does not prove that an image has no risk. The
saved Trivy Operator reports still have Unknown counts. The kind cluster is a
small learning setup, not a production cluster. The Falco to SARIF path is an
adapter pipeline, not a full SOC or SIEM stream. Within these limits, the
project shows why static, config and runtime checks work best together. It
also shows why the weak and fixed images should be checked side by side.

Next steps are to publish sanitized run outputs, find the source of the
remaining Unknown records, and measure CPU and memory use under load.
