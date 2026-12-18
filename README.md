# FileBox container security lab

FileBox is a small Go HTTP service. The project uses it to show image scanning,
Kubernetes checks and runtime detection with open source tools.

The project has two versions of one service.

- `demo-vuln` has old code and old packages on purpose.
- `demo-safe` has fixes for the same problems.

Both versions use the same routes: `/`, `/upload`, `/download`, `/files`,
`/unzip`, `/version` and `/healthz`.

## Test scope

Use this project only in a closed lab. The app has no login, no access control,
no TLS, no file encryption, no antivirus check, no rate limit and no user quota.
These features are not part of this project.

## Problems in `demo-vuln`

- **Upload path traversal.** The `name` field goes to `filepath.Join(uploadDir, name)`.
  A name like `../../outside.txt` can write a file outside the upload folder.
- **Download path traversal.** The `file` query value also goes to `uploadDir`.
  A request with `../../../../etc/passwd` can read a file outside the store.
  `http.ServeFile` does not stop this because the path comes from the query.
- **Zip Slip.** The sender controls each ZIP entry name. The code calls
  `filepath.Join(dest, f.Name)` without a check. A name like `../../outside.txt`
  can escape the extract folder and overwrite another file.
- **Zip bomb and large extract.** The vulnerable code has no limit for archive
  size, entry count, entry size or total unpacked size. A small ZIP file can use
  much disk space and CPU.
- **Large HTTP upload.** `ParseMultipartForm(32 << 20)` limits only memory.
  The full request body has no limit. A large upload can fill the disk.
- **No HTTP server timeouts.** `http.ListenAndServe` has no `ReadHeaderTimeout`,
  `ReadTimeout`, `WriteTimeout` or `IdleTimeout`. A slow client can hold a
  connection and use server resources.
- **Range load.** `http.ServeFile` reads the `Range` header. This service does
  not need byte ranges. Complex multipart range requests add extra load.
- **Old Go package.** `demo-vuln/go.mod` pins `golang.org/x/text v0.3.5`.
  The `/version` handler calls `language.Parse`, so the package stays in the
  binary and in the container SBOM. This version is in the range of
  `GO-2021-0113` and `CVE-2021-38561`. The fix is in `v0.3.7` or later.
  A CVE in an image does not prove that the app can use the bad code.
- **File list leak.** The `/files` route has no login and returns file names.
  This shows information about stored files.

## Fixes in `demo-safe`

| Problem | Fix |
| --- | --- |
| Upload path traversal | Allow only one simple file name. Reject absolute paths, `..`, separators, control characters and hidden names. Check the final path stays in the upload folder. |
| Download path traversal | Use the same name check and path check. Send only regular files. |
| Symbolic link | Use `os.Lstat` before a download. Write to a temp file with mode `0600` and then rename it. |
| Zip Slip | Clean ZIP entry names. Reject absolute paths, `..`, Windows drive prefixes and paths outside the extract folder. Reject symbolic links. |
| Zip bomb | Limit the archive to 50 MiB, 1000 entries, one entry to 25 MiB and total unpacked data to 100 MiB. |
| Large multipart body | Use `http.MaxBytesReader` for the request body and `io.LimitReader` for the file. |
| Slow client | Use an explicit `http.Server` with header, read, write and idle timeouts. |
| Range load | Remove the `Range` header before `http.ServeContent`. |
| Old `x/text` CVE | The safe version has no external package and uses only the Go standard library. |
| Failed unzip | Remove a failed extract folder. Write files to a temp file first. |

## Limits of `demo-safe`

`demo-safe` is not a production file service.

- `/files` still shows file names for the demo.
- There are no users, ACLs or login.
- There is no TLS and no disk encryption.
- There is no malware check.
- There is no rate limit and no per-user quota.
- The app uses a local folder, not protected persistent storage.

## Run locally

You need Go 1.20 or newer.

Run the vulnerable version:

```bash
cd demo-vuln
go run .
```

Run the safe version:

```bash
cd demo-safe
go run .
```

Both versions listen on `http://localhost:8080` by default. Run them one at a
time, or change the port if you want both at once.

Upload a test file:

```bash
curl -F 'file=@example.txt' -F 'name=example.txt' \
  http://localhost:8080/upload
```

Test path traversal in the safe version:

```bash
curl -F 'file=@example.txt' -F 'name=../outside.txt' \
  http://localhost:8080/upload
```

The safe version returns HTTP `400` and `invalid file name`.

## Run in Kubernetes with kind

You need Docker, `kubectl` and `kind`. You can use Linux, macOS or WSL2.
Install `kubectl` from the
[Kubernetes guide](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/).
Install `kind` from the
[kind guide](https://kind.sigs.k8s.io/docs/user/quick-start/).
Check Docker first:

```bash
docker version
```

Create a cluster:

```bash
kind create cluster --name security-lab
kubectl cluster-info --context kind-security-lab
kubectl get nodes
```

Run these commands from the repository root. Build the images, load them into
the kind nodes and apply the manifests:

```bash
cd "$(git rev-parse --show-toplevel)"
docker build -t filebox:vuln ./demo-vuln
docker build -t filebox:safe ./demo-safe
kind load docker-image filebox:vuln filebox:safe --name security-lab
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/
kubectl -n security-lab wait --for=condition=Ready pod --all --timeout=120s
kubectl -n security-lab get pods,services
```

The manifests use `imagePullPolicy: Never`. If you skip `kind load
docker-image`, the Pods cannot find the local images on the nodes. After you
build new images with the same tags, load them again and restart the
Deployments.

Open two terminals and keep these commands running:

```bash
# Terminal 1: vulnerable version
kubectl -n security-lab port-forward service/demo-vuln 8081:8080
```

```bash
# Terminal 2: safe version
kubectl -n security-lab port-forward service/demo-safe 8082:8080
```

Check both services in a third terminal:

```bash
curl http://127.0.0.1:8081/version  # filebox 0.1.0
curl http://127.0.0.1:8082/version  # filebox 0.1.0-safe
```

Both containers listen on port `8080` inside their Pods. Service `demo-vuln`
selects Pods with label `variant: vuln`. Service `demo-safe` selects Pods with
label `variant: safe`. The local ports `8081` and `8082` separate the two
`port-forward` connections.

Files go to `emptyDir` and are lost when the Pod is deleted. The effect of
`k8s/network-policy.yaml` depends on the cluster network plugin. A
NetworkPolicy object alone does not prove that traffic is filtered.

## Trivy Operator in kind

Run these commands in the repository root after you deploy both Deployments.
You need Helm 3. See the [Helm guide](https://helm.sh/docs/intro/install/).
The lab values are in `helm/trivy-values.yaml`. They limit the operator to
namespace `security-lab` and use `rootfs`. In this mode Trivy finds packages in
the Go binary. See the
[Trivy Go coverage page](https://trivy.dev/docs/latest/coverage/language/golang/).
In the tested `filesystem` mode, the reports did not find `golang.org/x/text`
in the binary.

```bash
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update
helm upgrade --install trivy-operator aqua/trivy-operator \
  --version 0.39.0 \
  --namespace trivy-system --create-namespace \
  -f helm/trivy-values.yaml
kubectl -n trivy-system rollout status deployment/trivy-operator
```

`runAsUser: 0` is only for scan Jobs. The `rootfs` mode needs read access to
container files. The main FileBox Pods still run as UID `65532`. The values
mount an extra `emptyDir` at `/app/data` because the Dockerfile sets
`TMPDIR=/app/data`. Without a writable folder, the scan stops with
`permission denied`.

The first run creates a Job in `trivy-system`. An init container downloads a
vulnerability database of about 147 MiB. If a Pod shows `Init:1/2`, no
`VulnerabilityReport` exists yet. The Jobs are deleted after they finish, but
the reports stay in `security-lab`.

```bash
kubectl -n trivy-system get jobs,pods
kubectl -n security-lab get vulnerabilityreports \
  -o custom-columns=NAME:.metadata.name,HIGH:.report.summary.highCount,UNKNOWN:.report.summary.unknownCount
kubectl -n security-lab get vulnerabilityreports -o yaml
```

In the first saved run, `demo-vuln` had `HIGH=2` for `CVE-2021-38561` and
`CVE-2022-32149` in `golang.org/x/text v0.3.5`. Two other CVEs in this package
got severity `UNKNOWN` from the operator. `demo-safe` had `HIGH=0`. The counts
change with the vulnerability database. For a comparison, also check
`resource`, `installedVersion` and `vulnerabilityID` in the YAML report.

The `rootfs` mode scans the full Job file system. This includes the Trivy
binary. In the tested run, extra `UNKNOWN` findings for `golang.org/x/net` and
`stdlib` came from the scanner, not from FileBox. The scanner used Go `1.27.4`
and FileBox used Go `1.27.5`. For a direct image check, run Trivy in Docker:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  mirror.gcr.io/aquasec/trivy:0.77.0 \
  image --scanners vuln --list-all-pkgs \
  --db-repository mirror.gcr.io/aquasec/trivy-db \
  filebox:vuln
```

If you change the Helm values after the first scan, update the release,
restart the operator and delete old ReplicaSet reports. You do not need to
restart Kubernetes or FileBox.

```bash
helm upgrade trivy-operator aqua/trivy-operator \
  --version 0.39.0 --namespace trivy-system \
  -f helm/trivy-values.yaml
kubectl -n trivy-system rollout restart deployment/trivy-operator
kubectl -n trivy-system rollout status deployment/trivy-operator
kubectl -n security-lab delete vulnerabilityreports \
  -l trivy-operator.resource.kind=ReplicaSet
kubectl -n trivy-system get jobs,pods
```

The saved reports from the first run are in
[`reports/trivy-vuln.yaml`](reports/trivy-vuln.yaml) and
[`reports/trivy-safe.yaml`](reports/trivy-safe.yaml). The later retest is in
[`reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml`](reports/resources-retest-vQPqoC5P/operator-vulnerabilityreports.yaml).
In the first report, `vuln` had `UNKNOWN=10`. In the retest, `vuln` had
`HIGH=2` and `UNKNOWN=13`, and `safe` had `HIGH=0` and `UNKNOWN=8`. The
configuration report is in
[`reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml`](reports/resources-retest-vQPqoC5P/operator-configauditreports.yaml).

## Falco runtime detection

Falco watches system calls on Kubernetes nodes. It makes an alert when an event
matches a rule. This lab uses the rule `Terminal shell in container` with
priority `Notice`. An operator opens a shell in the FileBox container on
purpose. This is an allowed admin action. Trivy and Falco cover different
areas. Trivy checks known CVEs and config. Falco watches process behavior at
runtime.

### Install and check

Run these commands in the existing `kind-security-lab` cluster. The lab uses
Helm chart `9.2.2`, Falco `0.45.2` and the `modern_ebpf` driver. The driver
needs BPF ring buffer and BTF support in the Linux kernel on the node. After
the Helm install, check that the Pod is ready and that a test alert works.
Compatibility depends on the kernel and the host setup. See the
[Falco Helm guide](https://falco.org/docs/setup/kubernetes/) and the
[modern eBPF requirements](https://falco.org/docs/concepts/event-sources/kernel/#requirements).

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update falcosecurity

helm --kube-context kind-security-lab upgrade --install falco falcosecurity/falco \
  --version 9.2.2 \
  --namespace falco --create-namespace \
  --set driver.kind=modern_ebpf \
  --set tty=true \
  --set falco.json_output=true \
  --set falco.buffered_outputs=false \
  --wait --timeout 10m

kubectl --context kind-security-lab -n falco \
  rollout status daemonset/falco --timeout=180s
kubectl --context kind-security-lab -n falco get pods -o wide
kubectl --context kind-security-lab -n falco \
  logs daemonset/falco -c falco --tail=50
```

The chart runs Falco as a DaemonSet on the nodes. Wait for the rollout and for
all Pod containers. JSON output is on for saving events.

### Record logs in terminal 1

Start the log record before you trigger the event:

```bash
cd "$(git rev-parse --show-toplevel)"
falco_dir=$(mktemp -d)
printf 'Log folder: %s\n' "$falco_dir"

kubectl --context kind-security-lab -n falco \
  logs -f -l app.kubernetes.io/name=falco -c falco \
  --since=30s --tail=-1 --max-log-requests=10 \
  | tee "$falco_dir/falco.log"
```

`tee` shows the output and saves it to `falco.log` at the same time. The
selector reads all Falco Pods. The limit of 10 requests works for this small
lab cluster. Keep the command running. You need `falco_dir` after you stop the
record in the same terminal.

### Trigger an event in terminal 2

Open a shell in the running `demo-vuln` container:

```bash
kubectl --context kind-security-lab -n security-lab \
  exec -it deployment/demo-vuln -c filebox -- /bin/sh
```

Run these commands in the container:

```sh
id
exit
```

The rule fires when a shell starts with a terminal attached. The `-t` flag is
important. The `id` command shows the process user. `demo-vuln` uses Alpine and
has `/bin/sh`. The safe image uses `scratch` and has no shell. The rule is in
the [standard Falco rules](https://github.com/falcosecurity/rules/blob/main/rules/falco_rules.yaml).

### Save and view the alert in terminal 1

Wait for a line with `Terminal shell in container`, then press `Ctrl+C` to stop
the record. Falco keeps running in the cluster. Save only alerts for this rule
to a JSONL file:

```bash
grep -E '^[[:space:]]*\{.*"rule"[[:space:]]*:[[:space:]]*"Terminal shell in container"' \
  "$falco_dir/falco.log" \
  > "$falco_dir/falco-alerts.jsonl"

wc -l "$falco_dir/falco-alerts.jsonl"
python3 -m json.tool --json-lines "$falco_dir/falco-alerts.jsonl"
```

`falco.log` has all log lines. `falco-alerts.jsonl` has one JSON alert on each
line. On WSL you can open the folder with
`explorer.exe "$(wslpath -w "$falco_dir")"`.

### Saved result

On 15 December 2026 the lab saved one alert. The files are
[`falco.log`](reports/falco-1nAgR5at/falco.log) and
[`falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl).

| Field | Value |
| --- | --- |
| `time` | `2026-12-15T17:34:01.616491058Z` |
| `rule` | `Terminal shell in container` |
| `priority` | `Notice` |
| `source` | `syscall` |
| `output_fields.evt.type` | `execve` |
| `output_fields.proc.cmdline` | `sh` |
| `output_fields.proc.exepath` | `/bin/busybox` |
| `output_fields.proc.tty` | `34816` |
| `output_fields.user.uid` | `65532` |
| `output_fields.k8s.ns.name` | `security-lab` |
| `output_fields.k8s.pod.name` | `demo-vuln-89ff797c7-8wmfb` |
| `output_fields.container.id` | `171ca4100951` |

The event shows that `sh` started in the FileBox container. The `Notice`
priority belongs to the Falco rule. CVE and CVSS scores are separate and come
from Trivy. An admin who opens a shell is not proof of an attack. In this
setup Falco sends an alert. It does not block the process.

### If no alert appears

Check the Falco Pods, the app Pods, logs and events:

```bash
kubectl --context kind-security-lab -n security-lab get pods
kubectl --context kind-security-lab -n falco get pods -o wide
kubectl --context kind-security-lab -n falco \
  logs -l app.kubernetes.io/name=falco -c falco --tail=100
kubectl --context kind-security-lab -n falco get events --sort-by=.lastTimestamp
```

Check that the log record started before `kubectl exec -it` and that Helm has
`falco.json_output=true`. The rule has priority `Notice`. A filter for
`Warning` only will hide it. Kubernetes metadata depends on the collector. In
the saved alert the namespace, Pod and container are present.

## Kubescape, Syft and Grype

The folder `reports/static-LkOepYGv` has a saved set of reports from one tool
run. Kubescape checks Kubernetes configuration. Syft makes an SBOM of each
image. Grype matches the SBOM with its vulnerability database. Tool versions
and image IDs are in
[`tool-versions.txt`](reports/static-LkOepYGv/tool-versions.txt) and
[`images.json`](reports/static-LkOepYGv/images.json).

### Kubescape

The NSA-CISA scan ran on context `kind-security-lab` and namespace
`security-lab`. It passed 17 controls, failed 4 and skipped 5. The compliance
score is `72.22%` and coverage is `83.31%`. The report is marked `degraded`, so
the score is not a full cluster check. Full results are in
[`kubescape-nsa.json`](reports/static-LkOepYGv/kubescape-nsa.json) and
[`kubescape-nsa.txt`](reports/static-LkOepYGv/kubescape-nsa.txt).

In this first static report, two High findings apply to both Deployments.

| Control | Resources in the old report | Cause |
| --- | --- | --- |
| `C-0270` | `demo-vuln`, `demo-safe` | No `resources.limits.cpu` |
| `C-0271` | `demo-vuln`, `demo-safe` | No `resources.limits.memory` |

This snapshot was made before the limits were added to `demo-safe`. After the
change in `k8s/safe-deployment.yaml`, the retest is in
[`cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json). In the
retest `demo-safe` passes `C-0270` and `C-0271`, and `demo-vuln` still fails
both controls. The old JSON stays as a record of the first run.

The container security checks passed. These include non-root run, no privilege
escalation, read-only root file system, dropped capabilities and no automatic
ServiceAccount token mount. The NetworkPolicy check also passed. A policy
object does not prove that the network plugin filters traffic. You need a
separate test for that.

Two Medium findings apply to the built-in RBAC groups `kubeadm:cluster-admins`
and `system:masters`. Both link to the `cluster-admin` role. Kubescape notes
wide rights, including command execution in a Pod. This is part of the small
kind lab cluster, not a FileBox setting. For `system:masters` the report shows
system exceptions `w/exceptions`.

Five controls were skipped because the CLI had no cloud provider data and no
Kubelet data (`C-0066` to `C-0070`). A missing control in the report does not
mean the setting is safe. Host checks need the Kubescape Operator.

### Syft

Syft found 19 components in `filebox:vuln`: 16 Alpine packages and 3 Go
modules. They include `golang.org/x/text v0.3.5` and `stdlib go1.27.5`.
`filebox:safe` has only 2 Go modules: the main module at version `UNKNOWN` and
`stdlib go1.27.5`. This matches the `scratch` build of the safe image with no
external `x/text` package.

SBOM files:

- [Syft JSON vuln](reports/static-LkOepYGv/syft-vuln.json) and
  [CycloneDX vuln](reports/static-LkOepYGv/sbom-vuln.cdx.json);
- [Syft JSON safe](reports/static-LkOepYGv/syft-safe.json) and
  [CycloneDX safe](reports/static-LkOepYGv/sbom-safe.cdx.json).

### Grype

Grype scanned the Syft SBOM files. The database is valid. It uses schema
`v6.1.10` and was built at `2026-12-15T06:25:18Z`. The details are in
[`grype-db.json`](reports/static-LkOepYGv/grype-db.json).

For `filebox:vuln` Grype found 13 High match rows. There are no Critical
findings and no suppressed results. The rows map to 7 unique vulnerabilities:
four in `golang.org/x/text v0.3.5` and three in BusyBox. Grype maps each BusyBox
CVE to packages `busybox`, `busybox-binsh` and `ssl_client`. So 13 rows are not
13 unique CVEs.

| Grype ID | CVE alias | Component | Fixed version |
| --- | --- | --- | --- |
| `GHSA-ppp9-7jff-5vj2` | `CVE-2021-38561` | `golang.org/x/text` | `0.3.7` |
| `GHSA-69ch-w2m2-3vjp` | `CVE-2022-32149` | `golang.org/x/text` | `0.3.8` |
| `GO-2026-5970` | `CVE-2026-56852` | `golang.org/x/text` | `0.39.0` |
| `GO-2026-6629` | `CVE-2026-56851` | `golang.org/x/text` | `0.41.0` |
| `CVE-2026-38753` | none | BusyBox 1.38.0-r9 | none listed |
| `CVE-2026-38754` | none | BusyBox 1.38.0-r9 | none listed |
| `CVE-2026-38755` | none | BusyBox 1.38.0-r9 | none listed |

Grype used `cpe-match` for the three BusyBox CVEs. Check these matches against
Alpine advisories and the package version. Details are in
[`grype-vuln.txt`](reports/static-LkOepYGv/grype-vuln.txt) and
[`grype-vuln.json`](reports/static-LkOepYGv/grype-vuln.json). For the safe image
Grype found 0 matches: see
[`grype-safe.txt`](reports/static-LkOepYGv/grype-safe.txt) and
[`grype-safe.json`](reports/static-LkOepYGv/grype-safe.json).

A zero result covers only the found components and the used database. Grype
does not test FileBox HTTP logic or the reachable code path. A bad package
version alone does not prove that the app can be attacked through it.

### Compare with Trivy

Do not add the counts into one number. Trivy Operator scans the Job file system
with its own database and match rules. Grype reads the Syft SBOM with its own
database. For `vuln`, the saved Grype report has 13 High rows. In the retest,
Trivy Operator has `HIGH=2` and `UNKNOWN=13`. For `safe`, neither tool found a
High finding. Compare the component name, version, vulnerability ID, data source
and database date, not only the total count.

## SecObserve scanning and import

The script [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py) checks the
local Docker images `filebox:vuln` and `filebox:safe`. For each image it makes a
new Syft JSON SBOM and CycloneDX SBOM. It then runs Grype and saves JSON and
CycloneDX results. Trivy runs in Docker and scans the same image IDs. Trivy
saves CycloneDX results. The script also converts saved Falco events and
Kubescape results to SARIF. With `--upload` it sends components, CVEs, runtime
events and config findings to SecObserve through the API.

You need Python 3, Docker, Syft and Grype in `PATH`, and the two local images.
You do not need extra Python packages. The script does not build images,
install tools or start SecObserve. You do not need the Trivy CLI in the host.
The script uses `mirror.gcr.io/aquasec/trivy:0.77.0`, the Docker socket and the
cache `filebox-trivy-cache`. The first run pulls the image and database. You
can change the image with `--trivy-image`.

### Prepare SecObserve

Create these products in the SecObserve web UI: `FileBox-vuln`, `FileBox-safe`,
`FileBox-runtime` and `FileBox-config`. The first two hold SBOM and Grype/Trivy
results. `FileBox-runtime` holds Falco events. `FileBox-config` holds Kubescape
findings. Open your user page and create a **User API token**. The user needs
import rights in all four products, role `Upload` or higher. A Product API token
works for one product only and cannot upload all reports.

The default backend URL is `http://secobserve-backend.localhost/api`. This is
not the web UI URL `http://secobserve.localhost`. For another URL use
`--api-url` or `SO_API_BASE_URL`. You can give the backend address with or
without `/api`.

### Run in WSL or Linux

Make reports and upload them to SecObserve:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 scripts/scan_secobserve.py --upload
```

By default the script reads the newest `reports/falco-*/falco-alerts.jsonl`
file and prints its path. These files are saved events. The script does not
read Kubernetes logs and does not trigger alerts. To select one file, give the
path:

```bash
python3 scripts/scan_secobserve.py --upload \
  --falco-report reports/falco-1nAgR5at/falco-alerts.jsonl
```

For the demo use the JSONL from the current Falco record. If the file is
missing, the script prints a message and skips Falco. An empty or broken JSONL
stops the run. Use `--skip-falco` or `--skip-trivy` to leave out a tool in a new
run. `--falco-product NAME` changes the product for runtime events.

Kubescape uses the newest `reports/**/kubescape-nsa.json` by default. To choose
a file use `--kubescape-report PATH`. Use `--skip-kubescape` to skip it.
`--config-product NAME` changes the product for Kubescape findings.

The script asks for the API token with hidden input. It does not write the token
to files and does not put it in command arguments. To avoid typing it for each
run in one terminal:

```bash
read -rsp 'SecObserve User API token: ' SO_API_TOKEN
printf '\n'
export SO_API_TOKEN
python3 scripts/scan_secobserve.py --upload
```

Use `unset SO_API_TOKEN` to clear the token from the shell. To make reports
without uploading:

```bash
python3 scripts/scan_secobserve.py
```

After a local run the script prints a ready `--upload-only` command with the
report folder path. You can use it to send the same reports again after an API
error, without a new scan. This mode needs the saved CycloneDX files for both
images, the SARIF files for the run and the marker `scan-complete.json`. Old
folders with only Syft and Grype also work. `--upload-only` does not make new
reports. The `--skip-*` flags and `--falco-report` apply only to a new scan.

### How Trivy, Falco and Kubescape are imported

Trivy uploads a fresh scan of the local Docker images. The script does not
convert the saved Trivy Operator YAML files. Trivy Operator uses `rootfs` on Job
file systems, so its counts can differ from the direct Trivy scan. Grype and
Trivy use the standard
[CycloneDX import in SecObserve](https://secobserve.github.io/SecObserve/integrations/supported_scanners/).

Falco uses a JSONL to SARIF adapter because SecObserve has no native Falco
parser. The SecObserve UI shows these events with parser `SARIF` and scanner
`Falco runtime adapter` in product `FileBox-runtime`, service `falco`. The
description and evidence hold the original JSON, time, rule, priority, command,
Pod and namespace. These are runtime observations. The adapter does not give
them a CVE or CVSS score.

Falco priorities map to SecObserve severity in this way:

| Falco priority | SARIF level | SecObserve severity |
| --- | --- | --- |
| Emergency, Alert, Critical, Error | error | High |
| Warning | warning | Medium |
| Notice, Informational, Debug | note | Low |

This is adapter policy. The original priority stays in the evidence. For
example, `Terminal shell in container` with priority `Notice` shows as `Low`.
The SecObserve SARIF parser is in the SAST group. The format sets this type,
and the event text marks it as runtime.

Each unique Falco event gets its own file
`falco-events/falco-<SHA256 of event>.sarif` and a title with the time and event
ID. A new upload of the same JSON keeps the file name and the observation ID.
A new JSONL does not close old events. A missing event in a later log sample
does not mean the issue is fixed. An analyst must review and close these
observations by hand. This method is for a small lab log, not for a large
continuous log stream.

Kubescape uses a JSON to SARIF adapter. SecObserve has no native Kubescape
parser in this path. The script converts failed controls to SARIF results. It
uses scanner `Kubescape config adapter` in product `FileBox-config`, service
`kubescape`. Critical and High map to SARIF `error` and SecObserve `High`.
Medium maps to `warning` and `Medium`. Low maps to `note` and `Low`. The
original Kubescape control is in the result properties. Each upload sends one
`kubescape.sarif` file.

### Results and repeat runs

Each run makes a new report folder with a time stamp. It holds SBOM files,
Grype and Trivy reports, image IDs, tool versions, Grype database data,
Kubescape SARIF, a copy of `falco-source.jsonl` and SARIF files in
`falco-events/`. An upload also saves API responses `import-*.json` with counts
for new, updated and closed findings or components. New run folders are not in
Git. The reference reports in `reports/static-LkOepYGv` are saved in the
repository.

Open `FileBox-vuln` and `FileBox-safe` in SecObserve. Components show the image
contents. Observations show Grype and Trivy results. Open `FileBox-runtime` for
Falco and `FileBox-config` for Kubescape. The number of findings depends on the
images and current databases. Matches are not unique CVEs. One CVE can appear
in both scanners. Do not add their counts. SecObserve has
[cross-scanner deduplication](https://secobserve.github.io/SecObserve/usage/import_observations/#cross-scanner-deduplication).
The script does not change this setting.

Upload file names are stable: `grype-vuln.cdx.json`, `grype-safe.cdx.json`,
`trivy-vuln.cdx.json` and `trivy-safe.cdx.json`. The image scans do not set a
branch or service. A new import to the same product and check updates existing
observations and marks missing ones as `Resolved`. Old manual imports with a
different file name, branch or service count as separate checks.

All selected scans and conversions must pass before upload. If one fails, the
script stops with a non-zero code. It does not import a partial run. Uploads
for products are separate HTTP requests. If the API returns an error in the
middle, earlier imports are already saved. Fix the cause and run
`--upload-only` for the same folder again.

Help pages: [API tokens](https://secobserve.github.io/SecObserve/integrations/rest_api/),
[observation import](https://secobserve.github.io/SecObserve/usage/import_observations/)
and [SBOM upload](https://secobserve.github.io/SecObserve/usage/upload_sbom/).

## Check the safe version

```bash
cd demo-safe
go test ./...
go vet ./...
```

## Automated tests

Run `./tests/run.sh` from the repository root. The suite checks the HTTP API of
both versions and path checks in `demo-safe`. See
[tests/README.md](tests/README.md) for coverage and other commands.

## Project documents

- [Final report](REPORT.md)
- [Demo script](docs/DEMO.md)
- [Project description](docs/PROJECT.md)
- [Test guide](tests/README.md)

Saved reports are in `reports/`. Trivy Operator reports are in
[`reports/trivy-safe.yaml`](reports/trivy-safe.yaml) and
[`reports/trivy-vuln.yaml`](reports/trivy-vuln.yaml). The Falco event is in
[`reports/falco-1nAgR5at/falco-alerts.jsonl`](reports/falco-1nAgR5at/falco-alerts.jsonl).
Kubescape, Syft and Grype reports are in
[`reports/static-LkOepYGv`](reports/static-LkOepYGv). The direct Trivy check
from 18 December 2026 is in
[`reports/direct-trivy-20261218`](reports/direct-trivy-20261218).
