# Runtime Container Vulnerability Scanning: From Static Image Checks to Continuous SOC-Ready Detection with Open-Source Tools

## Report/Demo links

- Application repository: <https://github.com/Retr0-46/vulnerable-pod>
- Docker Hub image repository: **TODO: add the public Docker Hub URL for the `vuln` and `safe` tags**.
- Proof-of-concept demonstration video: **TODO: add the final video URL**.

The local image names `filebox:vuln` and `filebox:safe` are Docker tags used by the laboratory. They are not public Docker Hub links by themselves.

## Project goal

The project demonstrates a complete container-security workflow in an isolated Kubernetes cluster. An intentionally vulnerable FileBox image is deployed beside a hardened image. Static image scanners identify vulnerable components, Kubernetes scanners check workload configuration, Falco detects a runtime shell event, and SecObserve aggregates the imported findings for triage. The two image variants are then compared to show the effect of remediation.

## I. Environment preparation

The laboratory was run on a Windows host with Ubuntu in WSL2 and Docker Desktop providing the container runtime. A kind cluster named `kind-security-lab` was used as the isolated Kubernetes environment. The application resources were deployed in namespace `security-lab`; Trivy Operator was deployed in `trivy-system`; Falco was deployed in its own `falco` namespace. SecObserve ran as a separate Docker Compose stack.

The tools had the following roles:

| Tool | Role | Execution location |
| --- | --- | --- |
| kind, kubectl, Docker | Cluster and image lifecycle | WSL2/Docker Desktop |
| Trivy Operator | Continuous vulnerability and configuration reports for Kubernetes workloads | `trivy-system` namespace |
| Falco | Runtime syscall detection | Kubernetes cluster |
| Kubescape | Kubernetes control and workload configuration checks | WSL2 CLI |
| Syft | Software Bill of Materials (SBOM) generation | WSL2 CLI |
| Grype | Vulnerability matching against the Syft SBOM | WSL2 CLI |
| Trivy CLI | Direct image vulnerability scan | Docker container, using the Docker socket |
| SecObserve | Vulnerability-management aggregation and triage | Docker Compose |

The saved tool versions were Kubescape 4.0.21, Syft 1.57.2, Grype 0.122.1, and Trivy 0.77.0. The final scripted run used the local image digests recorded in [`scan-complete.json`](reports/secobserve-20261217T184415Z-wls5jm6i/scan-complete.json): `filebox:vuln` was `sha256:afe8f0c8f995c2666c2c92b8beaffc15883405e0ba9c42393a5ecbb9753393ac`, and `filebox:safe` was `sha256:8cf902304646505d900113e689be4f68beb8b5d63cd00eadd1da41b0088cc543`.

Evidence of the environment preparation is shown in:

- [kind cluster creation](screenshots/create_kb_cluster.png);
- [FileBox pods and resource settings](screenshots/created_filebox_pods.png);
- [FileBox and Trivy Operator pods](<screenshots/trivy_vuln_safe pods.png>);
- [Falco deployment](screenshots/falco.png).

The application is intentionally kept in a small cluster so that every generated report can be traced to one of the two FileBox deployments.
The full reproducible command sequence used for the demonstration is documented in [`for_demo.md`](for_demo.md).

## II. Choosing or writing a vulnerable application

The application is a small Go HTTP service called FileBox. It accepts file uploads, lists stored files, downloads files, extracts ZIP archives, and exposes `/healthz` and `/version` endpoints. The source and deployment manifests are kept in the application repository linked above.

Two variants of the same application were built:

- `demo-vuln` uses `golang.org/x/text v0.3.5`, an intentionally old dependency selected so that the image scanners produce reproducible findings. Its HTTP handlers also contain deliberately unsafe file-path and resource-handling patterns for the security demonstration: attacker-controlled upload paths, download paths, unsafe ZIP extraction, unrestricted upload/archive sizes, and an HTTP server without explicit timeouts.
- `demo-safe` removes the old `x/text` dependency, uses a `scratch` runtime image, validates file and archive paths, applies extraction limits and request handling checks, and includes the Kubernetes resource limits and requests required by the configuration checks.

The vulnerable and safe versions are deployed at the same time. This makes the comparison easier to demonstrate: both images implement the same application workflow, while the safe version changes the dependency, image base, application checks, and Kubernetes resource policy.

The application image configuration can be reviewed in [`demo-vuln/Dockerfile`](demo-vuln/Dockerfile), [`demo-safe/Dockerfile`](demo-safe/Dockerfile), and the manifests in [`k8s/`](k8s/). The vulnerable deployment intentionally has no CPU or memory requests/limits, while [`k8s/safe-deployment.yaml`](k8s/safe-deployment.yaml) defines them explicitly.

## III. Running the selected tools for automated testing

### Static image and SBOM scans

Syft first creates a component inventory. Grype consumes the Syft JSON SBOM and emits both JSON and CycloneDX vulnerability reports. The final automated run produced the following comparison:

| Scan | `filebox:vuln` | `filebox:safe` | Evidence |
| --- | ---: | ---: | --- |
| Syft artifacts | 19 | 2 | [`syft-vuln.json`](reports/secobserve-20261217T184415Z-wls5jm6i/syft-vuln.json), [`syft-safe.json`](reports/secobserve-20261217T184415Z-wls5jm6i/syft-safe.json) |
| Grype matches | 10 High | 0 | [`grype-vuln.json`](reports/secobserve-20261217T184415Z-wls5jm6i/grype-vuln.json), [`grype-safe.json`](reports/secobserve-20261217T184415Z-wls5jm6i/grype-safe.json) |
| Direct Trivy vulnerabilities | 5 | 0 | [`trivy-vuln.cdx.json`](reports/secobserve-20261217T184415Z-wls5jm6i/trivy-vuln.cdx.json), [`trivy-safe.cdx.json`](reports/secobserve-20261217T184415Z-wls5jm6i/trivy-safe.cdx.json) |

The older static run retained in [`reports/static-LkOepYGv/`](reports/static-LkOepYGv/) is also included as a reproducible baseline. Counts can differ between runs because the scanners use different vulnerability databases, scan scopes, and image digests. The report therefore treats the final run directory as the primary evidence set.

### Trivy Operator

Trivy Operator continuously created `VulnerabilityReport` and `ConfigAuditReport` resources for the running workloads. The final saved vulnerability reports show:

| Image | Critical | High | Medium | Low | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: |
| `filebox:safe` | 0 | 0 | 0 | 0 | 8 |
| `filebox:vuln` | 0 | 2 | 0 | 0 | 13 |

The original Kubernetes reports are preserved in [`operator-vulnerabilityreports.yaml`](reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml). The corresponding configuration reports are in [`operator-configauditreports.yaml`](reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml). The vulnerable deployment has four Low configuration findings related to unspecified CPU and memory requests/limits; the safe deployment has no such findings in the saved report.

### Kubescape

Kubescape was used for a focused retest of controls C-0270, “Ensure CPU limits are set”, and C-0271, “Ensure memory limits are set”. The JSON result in [`cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json) shows both controls passing for `demo-safe` and failing for `demo-vuln`. This demonstrates the effect of adding the resource requests and limits to the safe deployment.

### Falco runtime detection

Falco generated a runtime event for the `demo-vuln` pod when a shell was spawned in a container with an attached terminal. The event was saved as JSONL in [`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl). The event contains the rule `Terminal shell in container`, priority `Notice`, process `sh`, executable `/bin/busybox`, namespace `security-lab`, and pod `demo-vuln-89ff797c7-8wmfb`.

This is a runtime detection result. It does not claim that a CVE was exploited; it records suspicious process activity associated with the running container.

## IV. Writing or using existing scripts to upload the generated reports to the vulnerability management platform

The automation is implemented in [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py). A normal run performs the following steps for both image variants:

1. Resolve the exact local image digests.
2. Generate Syft JSON and CycloneDX SBOM files.
3. Run Grype against the Syft SBOM and write JSON and CycloneDX results.
4. Run Trivy 0.77.0 in a Docker container against the same local image and write CycloneDX results.
5. Read the saved Falco JSONL export, deduplicate events by a stable hash, and convert each event to one SARIF file.
6. Validate the CycloneDX and SARIF files before import.
7. Upload the SBOM, Grype, Trivy, and Falco reports to their SecObserve products.

The command used for a new scan and upload is:

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project
python3 scripts/scan_secobserve.py --upload
```

The script asks for the SecObserve API token without displaying it. It stores every input report and API response in a timestamped `reports/secobserve-*` directory. A completed run is listed by [`scan-complete.json`](reports/secobserve-20261217T184415Z-wls5jm6i/scan-complete.json). An existing run can be re-uploaded without scanning again with:

```bash
python3 scripts/scan_secobserve.py \
  --upload-only reports/secobserve-20261217T184415Z-wls5jm6i
```

The final upload responses are preserved in [`reports/secobserve-20261217T181751Z-li3veysj/`](reports/secobserve-20261217T181751Z-li3veysj/). They show 10 Grype observations updated, 7 Trivy observations updated, and one new Falco observation. The Falco conversion is a compatibility adapter because SecObserve accepts SARIF for this import path; the original Falco priority and complete event are retained in the SARIF properties and message.

The script is covered by 14 automated tests, including local API import tests and SARIF schema validation. Syft is an SBOM generator, so it supplies component data to Grype rather than producing a separate vulnerability alert. Kubescape remains a separate Kubernetes configuration report in this project.

## V. An alert on the vulnerability management platform from each of the integrated tools

SecObserve contains observations from the Grype, Trivy, and Falco import paths. The following screenshots provide the visual evidence:

- [Grype findings in SecObserve](screenshots/SecObserve_imported_reports.png) shows High observations for `FileBox-vuln`, including `golang.org/x/text:v0.3.5` and BusyBox components.
- [Trivy findings in SecObserve](screenshots/SecObserve_trivy_reports.png) shows High observations whose scanner is `trivy`.
- [Combined Grype and Trivy view](screenshots/SecObserve_trivy_grype.png) shows both scanner names in the same SecObserve observation list.
- [Expanded CVE detail](screenshots/SecObserve_CVE.png) shows a High/Open `GHSA-69ch-w2m2-3vjp` observation for `golang.org/x/text v0.3.5`, the CycloneDX parser, Grype 0.122.1, CVSS 7.5, and the component references.

The Falco observation was imported as product `FileBox-runtime` and service `falco`. Its source evidence is [`falco-source.jsonl`](reports/secobserve-20261217T181751Z-li3veysj/falco-source.jsonl), its converted SARIF is [`falco-aefc706de51d35d80c1f8f152cf7df19a7b2898e201f7c069cd9cdefd0f0aceb.sarif`](reports/secobserve-20261217T184415Z-wls5jm6i/falco-events/falco-aefc706de51d35d80c1f8f152cf7df19a7b2898e201f7c069cd9cdefd0f0aceb.sarif), and the SecObserve API response is [`import-falco-aefc706de51d35d80c1f8f152cf7df19a7b2898e201f7c069cd9cdefd0f0aceb.json`](reports/secobserve-20261217T181751Z-li3veysj/import-falco-aefc706de51d35d80c1f8f152cf7df19a7b2898e201f7c069cd9cdefd0f0aceb.json).

Falco `Notice` is mapped to SARIF `note`, which SecObserve displays as Low according to the generic SARIF severity mapping. This is an import policy and is not a CVSS score. The original Falco priority remains in the observation evidence.

The SecObserve screenshots currently cover the vulnerability observations. For the final submission, add one screenshot filtered to `FileBox-runtime`/`falco` and, if desired, one `FileBox-safe` screenshot showing the clean comparison. The machine-readable import response already proves that the Falco observation was accepted.

## VI. Difficulties faced

The implementation exposed several practical integration issues:

1. **`trivy: command not found`.** A running Trivy Operator does not install the Trivy CLI into the WSL shell. Operator jobs scan Kubernetes workloads inside the cluster; the local command is a separate installation. The script solved this by running the pinned Trivy CLI image through Docker and scanning the exact local image digest.
2. **Grype was started before Syft.** Grype reported that `syft-vuln.json` and `syft-safe.json` did not exist. The correct order is Syft SBOM generation first, then Grype with `sbom:<path>`.
3. **Namespace confusion.** FileBox pods are in `security-lab`, while the Trivy Operator pod and its scan jobs are in `trivy-system`. Querying only the application namespace does not show the operator components.
4. **SecObserve import formats.** CycloneDX works for the image/SBOM scanners, while the saved Falco JSONL is not a native SecObserve import format. The project therefore converts Falco events to SARIF and keeps the original JSON event inside the observation evidence.
5. **Kubescape output panic.** A Kubescape pretty-printer panic occurred while printing the human-readable control table. The JSON control output was used for the saved result and checked before treating the scan as complete.
6. **Shell variable expansion.** An unset `$demo_dir` caused `kubectl` output redirection to target `/operator-vulnerabilityreports.yaml`, producing `Permission denied`. The final workflow uses explicit, timestamped report directories.
7. **Different scanner counts.** Grype, direct Trivy, and Trivy Operator use different databases, parsers, scan scopes, and timestamps. Their counts should be compared by image, severity, component, and report timestamp rather than expected to be identical.

No API token or password is included in the repository, screenshots, or report.

## VII. Conclusion, contemplations, and judgement

The experiment demonstrates all major stages of the requested workflow. The vulnerable FileBox image produced repeatable component and vulnerability findings; the safe image reduced the Grype and direct Trivy findings to zero in the final scripted run. Trivy Operator independently reported two High findings for the vulnerable running workload and zero High findings for the safe workload. Kubescape confirmed that the safe deployment passed the CPU and memory limit controls while the vulnerable deployment failed them. Falco detected a shell spawned inside the vulnerable container, providing a runtime signal that static image scanning cannot provide.

The tools answer different questions:

- Syft provides the inventory needed to reproduce and explain dependency findings.
- Grype and Trivy identify vulnerable packages using different databases and matching logic.
- Trivy Operator repeats image and configuration checks against deployed Kubernetes objects.
- Kubescape evaluates workload and cluster configuration controls.
- Falco observes process behavior at runtime.
- SecObserve provides one place to sort and prioritize the imported observations.

The clean result from one scanner does not prove that an image has no security risk. The saved reports still contain Unknown counts in Trivy Operator, and the kind cluster is a small educational environment rather than a production cluster. Falco-to-SARIF import also remains an adapter pipeline rather than a full SOC/SIEM stream. Within those limits, the project shows why static, configuration, and runtime controls should be used together and why the vulnerable and remediated images should be tested side by side.

## Evidence index and final submission checklist

- [ ] Replace the Docker Hub placeholder with the public image repository URL.
- [ ] Replace the demonstration-video placeholder with the final video URL.
- [ ] Add a SecObserve screenshot filtered to the `FileBox-runtime`/`falco` observation.
- [ ] Optionally add a `FileBox-safe` SecObserve screenshot for the clean comparison.
- [x] Include the application repository link.
- [x] Include environment, application, scanner, upload-script, SecObserve, difficulty, and conclusion sections.
- [x] Preserve the final scan and upload artifacts under `reports/`.
