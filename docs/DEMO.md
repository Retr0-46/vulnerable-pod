# FileBox cluster rebuild and video demo

Run the commands in **Ubuntu on WSL2**. Docker Desktop must be running.
The order is:

1. Save the old results.
2. Rebuild the kind cluster.
3. Deploy FileBox.
4. Install Trivy Operator and Falco again.
5. Check the fixes.
6. Upload Syft, Grype, Trivy, Falco and Kubescape data to SecObserve.

**Step 2 deletes the `security-lab` cluster. It deletes the cluster resources
and the FileBox files in `emptyDir`.** Saved files in the project folder stay.
SecObserve runs in Docker Compose. A new kind cluster does not remove it.

Download the tool images and databases before you record the video. In the
video, show the results of steps 3 to 7, the Falco event and the SecObserve
import. Run the main commands in terminal 1. The `demo_dir` variable must stay
in this terminal until the end. Terminals 2 and 3 are for `port-forward`.
Terminal 4 records the Falco logs.

If you open a new terminal or come back later, set the report folder again.
Bash variables do not move between terminals. This block makes a new folder
for the rest of the demo:

```bash
cd "$(git rev-parse --show-toplevel)"
mkdir -p reports
demo_dir=$(mktemp -d "$PWD/reports/video-XXXXXXXX")
printf 'Report folder for this terminal: %s\n' "$demo_dir"
```

To use an old folder, set `demo_dir` to its full path instead of using
`mktemp`. An empty `$demo_dir` turns `"$demo_dir/operator-vulnerabilityreports.yaml"`
into `/operator-vulnerabilityreports.yaml`. That causes `Permission denied`.
Do not use `sudo` for this.

## 0. Check the tools and make a report folder

You need `docker`, `kind`, `kubectl`, `helm`, `kubescape`, `syft`, `grype`
and `python3`.

```bash
cd "$(git rev-parse --show-toplevel)"

docker version --format '{{.Server.Version}}'
kind version
kubectl version --client
helm version --short
kubescape version
syft version
grype version
python3 --version

mkdir -p reports
demo_dir=$(mktemp -d "$PWD/reports/video-XXXXXXXX")
printf 'Report folder for this demo: %s\n' "$demo_dir"
date -Iseconds > "$demo_dir/started-at.txt"
```

If a command is missing or Docker is down, fix it before you go on.

## 1. Check the safe limits and save the old cluster state

The `filebox` container in `k8s/safe-deployment.yaml` has this block:

```yaml
          resources:
            requests:
              cpu: "100m"
              memory: "64Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
```

Look at the file before you deploy:

```bash
cat k8s/safe-deployment.yaml
```

`100m` is a request for 0.1 CPU. `500m` is a limit of 0.5 CPU. The memory
limit is 256 MiB. These are starting values for the lab. `demo-vuln` has no
resource settings. It stays as the old version for comparison with the fixed
`demo-safe`.

Save the objects and reports if the old cluster still exists:

```bash
(
  set -euo pipefail
  if kind get clusters | grep -Fxq security-lab; then
    kubectl --context kind-security-lab -n security-lab \
      get deployments,services,networkpolicies -o yaml \
      > "$demo_dir/before-workloads.yaml"

    if kubectl --context kind-security-lab get crd \
      vulnerabilityreports.aquasecurity.github.io >/dev/null 2>&1; then
      kubectl --context kind-security-lab -n security-lab \
        get vulnerabilityreports -o yaml \
        > "$demo_dir/before-vulnerabilityreports.yaml"
    fi

    if kubectl --context kind-security-lab get crd \
      configauditreports.aquasecurity.github.io >/dev/null 2>&1; then
      kubectl --context kind-security-lab -n security-lab \
        get configauditreports -o yaml \
        > "$demo_dir/before-configauditreports.yaml"
    fi
  fi
)
```

Check the saved files. If a copy fails, fix it before you delete the cluster.
The first saved Kubescape result is
[`reports/static-LkOepYGv/kubescape-nsa.txt`](../reports/static-LkOepYGv/kubescape-nsa.txt).
In that report, both Deployments had no CPU and memory limits.

## 2. Rebuild the cluster

Stop the old `port-forward` commands and log readers with `Ctrl+C` in their
terminals. Run this block only for a full rebuild:

```bash
(
  set -e
  kind delete cluster --name security-lab
  kind create cluster --name security-lab --wait 180s
  kubectl --context kind-security-lab get nodes
)
```

Wait for a node with status `Ready`.

## 3. Build and deploy both FileBox versions

```bash
(
  set -e
  docker build -t filebox:vuln ./demo-vuln
  docker build -t filebox:safe ./demo-safe
  kind load docker-image filebox:vuln filebox:safe --name security-lab

  kubectl --context kind-security-lab apply -f k8s/namespace.yaml
  kubectl --context kind-security-lab apply -f k8s/

  kubectl --context kind-security-lab -n security-lab \
    rollout status deployment/demo-vuln --timeout=180s
  kubectl --context kind-security-lab -n security-lab \
    rollout status deployment/demo-safe --timeout=180s
)

kubectl --context kind-security-lab -n security-lab get deployments,pods,services
docker image inspect filebox:vuln filebox:safe \
  --format '{{.RepoTags}} {{.Id}}' > "$demo_dir/images.txt"
```

Both Deployments must be ready. `imagePullPolicy: Never` needs the images in
the kind nodes before the Pods start.

Show the resource settings and security settings:

```bash
kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,CPU_REQUEST:.spec.template.spec.containers[0].resources.requests.cpu,CPU_LIMIT:.spec.template.spec.containers[0].resources.limits.cpu,MEMORY_REQUEST:.spec.template.spec.containers[0].resources.requests.memory,MEMORY_LIMIT:.spec.template.spec.containers[0].resources.limits.memory'

kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,UID:.spec.template.spec.securityContext.runAsUser,READONLY_ROOT:.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem,PRIVILEGE_ESCALATION:.spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation'
```

You should see `100m`, `500m`, `64Mi`, `256Mi` for safe and `<none>` for vuln.
Both versions use UID `65532`, a read-only root file system and no privilege
escalation.

What to say: "`demo-safe` is the fixed version of `demo-vuln`. We removed the
old package. We added input checks and resource limits. Both versions run
together for comparison."

## 4. Install Trivy Operator again

```bash
(
  set -e
  helm repo add aqua https://aquasecurity.github.io/helm-charts/
  helm repo update aqua

  helm --kube-context kind-security-lab upgrade --install \
    trivy-operator aqua/trivy-operator \
    --version 0.39.0 \
    --namespace trivy-system --create-namespace \
    -f helm/trivy-values.yaml \
    --wait --timeout 10m
)

kubectl --context kind-security-lab -n trivy-system get pods,jobs
```

The first scan can take some minutes. A ready operator does not mean the
reports are ready. Run these commands again until reports appear:

```bash
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
  -o 'custom-columns=IMAGE:.report.artifact.tag,CRITICAL:.report.summary.criticalCount,HIGH:.report.summary.highCount,UNKNOWN:.report.summary.unknownCount,UPDATED:.report.updateTimestamp'

kubectl --context kind-security-lab -n security-lab get configauditreports \
  -o 'custom-columns=NAME:.metadata.name,HIGH:.report.summary.highCount,MEDIUM:.report.summary.mediumCount,LOW:.report.summary.lowCount'
```

Save the full reports. ReplicaSet names change after a rebuild. These commands
get all reports in the namespace without fixed hashes:

```bash
(
  set -eu
  : "${demo_dir:?Set demo_dir in this terminal first}"
  test -d "$demo_dir"
  kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
    -o yaml > "$demo_dir/operator-vulnerabilityreports.yaml"
  kubectl --context kind-security-lab -n security-lab get configauditreports \
    -o yaml > "$demo_dir/operator-configauditreports.yaml"

  less "$demo_dir/operator-vulnerabilityreports.yaml"
)
```

In `less`: use `/golang.org/x/text` to search, `n` for the next match and `q`
to quit. Show the component, installed version, CVE, severity and fixed
version. The scan Jobs are deleted when they finish. It is normal that they
are gone after the check.

Counts depend on the database. In the first saved run, Operator showed 2 HIGH
and 10 UNKNOWN for vuln. It showed 0 HIGH and 8 UNKNOWN for safe. The `rootfs`
mode also sees the scanner binary. The common UNKNOWN findings are explained
in the README. In the video, use the real result. Do not treat UNKNOWN as low
risk.

## 5. Install Falco again

```bash
(
  set -e
  helm repo add falcosecurity https://falcosecurity.github.io/charts
  helm repo update falcosecurity

  helm --kube-context kind-security-lab upgrade --install \
    falco falcosecurity/falco \
    --version 9.2.2 \
    --namespace falco --create-namespace \
    --set driver.kind=modern_ebpf \
    --set tty=true \
    --set falco.json_output=true \
    --set falco.buffered_outputs=false \
    --wait --timeout 10m

  kubectl --context kind-security-lab -n falco \
    rollout status daemonset/falco --timeout=180s
)

kubectl --context kind-security-lab -n falco get pods -o wide
kubectl --context kind-security-lab -n falco logs daemonset/falco -c falco --tail=30
```

## 6. Run Kubescape again to check the resource fix

Use terminal 1. First save the limit checks to JSON. Then save the full NSA
report. In Kubescape `v4.0.21`, the detailed table can fail with
`panic: interface conversion: interface {} is nil, not string` in
`shortFormatResource`. Use JSON, view `control` and turn off verbose mode.
Print the success message only after the command ends and the JSON check
passes:

```bash
(
  set -euo pipefail
  : "${demo_dir:?Set demo_dir in this terminal first}"
  test -d "$demo_dir"
  kubescape scan control C-0270,C-0271 \
    --kube-context kind-security-lab \
    --include-namespaces security-lab \
    --keep-local --view control --verbose=false --format json \
    --output "$demo_dir/kubescape-cpu-memory.json"
  python3 -m json.tool "$demo_dir/kubescape-cpu-memory.json" > /dev/null
  printf 'Checked JSON: %s\n' "$demo_dir/kubescape-cpu-memory.json"

  kubescape scan framework nsa \
    --kube-context kind-security-lab \
    --include-namespaces security-lab \
    --keep-local --view control --verbose=false --format json \
    --output "$demo_dir/kubescape-nsa.json"
  python3 -m json.tool "$demo_dir/kubescape-nsa.json" > /dev/null
  printf 'Checked JSON: %s\n' "$demo_dir/kubescape-nsa.json"
)

kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,CPU_LIMIT:.spec.template.spec.containers[*].resources.limits.cpu,MEMORY_LIMIT:.spec.template.spec.containers[*].resources.limits.memory'
```

The last command shows the limits on the live Deployments. The check result
is in the Kubescape JSON. The warning `failed to get CRD security exceptions`
means the exceptions CRD is not installed. The scanner still uses its main
exceptions. This warning is separate from the table crash. A zero-length file
after a `panic` is not a ready report.

You should see `C-0270` and `C-0271` pass for `demo-safe`. They still fail for
`demo-vuln`. This checks the live cluster after the manifest change. The other
NSA findings, such as the kind RBAC findings, are a separate topic. If the
report is `degraded` or has skipped checks, say so on screen.

What to say: "In the first report, both Deployments had no limits. I added
requests and limits to safe. I deployed the app again and ran the check again.
The result shows if these two findings are fixed."

## 7. Show the app and scan the images directly

In terminal 2, keep this running:

```bash
kubectl --context kind-security-lab -n security-lab \
  port-forward --address 127.0.0.1 service/demo-vuln 8081:8080
```

In terminal 3:

```bash
kubectl --context kind-security-lab -n security-lab \
  port-forward --address 127.0.0.1 service/demo-safe 8082:8080
```

In terminal 1:

```bash
curl -fsS --max-time 10 http://127.0.0.1:8081/version
curl -fsS --max-time 10 http://127.0.0.1:8082/version

printf 'FileBox video demo\n' > "$demo_dir/hello.txt"
curl -fsS --max-time 10 \
  -F "file=@$demo_dir/hello.txt" -F 'name=hello-video.txt' \
  http://127.0.0.1:8082/upload
curl -fsS --max-time 10 http://127.0.0.1:8082/files
curl -fsS --max-time 10 \
  'http://127.0.0.1:8082/download?file=hello-video.txt' \
  -o "$demo_dir/downloaded.txt"
cmp "$demo_dir/hello.txt" "$demo_dir/downloaded.txt" && printf 'File content matches\n'

curl -sS --max-time 10 -w '\nHTTP %{http_code}\n' \
  -F "file=@$demo_dir/hello.txt" -F 'name=report:final.txt' \
  http://127.0.0.1:8082/upload
```

You should see a normal upload work. A bad name gives HTTP `400` and
`invalid file name`. In a browser, open `http://127.0.0.1:8081/` and
`http://127.0.0.1:8082/`.

For a direct Docker image scan, define this function in terminal 1. It avoids
a Trivy CLI install in WSL. Download the database before you record:

```bash
trivy_demo() {
  docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v filebox-trivy-cache:/root/.cache/ \
    -v "$PWD:/workspace:ro" -w /workspace \
    -e TRIVY_DB_REPOSITORY=mirror.gcr.io/aquasec/trivy-db \
    mirror.gcr.io/aquasec/trivy:0.77.0 "$@"
}

trivy_demo image --download-db-only --no-progress

for variant in vuln safe; do
  scan_exit=0
  trivy_demo image --quiet --image-src docker --scanners vuln \
    --severity HIGH,CRITICAL --exit-code 1 "filebox:$variant" || scan_exit=$?
  printf '%s: check code %s\n' "$variant" "$scan_exit"
done

trivy_demo config --quiet ./k8s
```

With HIGH or CRITICAL findings, the code is `1`. With no findings, the code is
`0`. Also read the error text. One code alone does not prove a good scan. The
safe image should have no CPU or memory request and limit findings. A CVE scan
does not test the HTTP logic fixes.

## 8. Trigger and save a Falco runtime alert

In terminal 4, start the log record **before you open the shell**:

```bash
cd "$(git rev-parse --show-toplevel)"
mkdir -p reports
falco_dir=$(mktemp -d "$PWD/reports/falco-XXXXXXXX")
printf 'Falco logs: %s\n' "$falco_dir"

kubectl --context kind-security-lab -n falco \
  logs -f -l app.kubernetes.io/name=falco -c falco \
  --since=30s --tail=-1 --max-log-requests=10 \
  | tee "$falco_dir/falco.log"
```

In terminal 1, open a shell in the vulnerable container:

```bash
kubectl --context kind-security-lab -n security-lab \
  exec -it deployment/demo-vuln -c filebox -- /bin/sh
```

Inside the container:

```sh
id
exit
```

Wait for `Terminal shell in container` in terminal 4. Stop the log record with
`Ctrl+C`. In the same terminal 4, save only the JSON events:

```bash
grep -E '^[[:space:]]*\{.*"rule"[[:space:]]*:[[:space:]]*"Terminal shell in container"' \
  "$falco_dir/falco.log" > "$falco_dir/falco-alerts.jsonl"

wc -l "$falco_dir/falco-alerts.jsonl"
python3 -m json.tool --json-lines "$falco_dir/falco-alerts.jsonl"
```

Show the rule, time, priority, command, UID, namespace and Pod. The priority of
this rule is `Notice`. It shows that a shell started. It does not prove that a
CVE was used for an attack. Falco sends an alert. It does not block the process.
The safe `scratch` image has no `/bin/sh`.

## 9. Syft, Grype, Trivy, Falco and Kubescape to SecObserve

SecObserve is a separate install. If you need to start the existing Compose
stack, do it before the recording and wait for the web page:

```bash
# Run these lines in your SecObserve folder.
docker compose up -d
docker compose ps
```

Open `http://secobserve.localhost`. You need the products `FileBox-vuln`,
`FileBox-safe`, `FileBox-runtime` and `FileBox-config`, plus a **User API token**
with import rights in all four products. If they exist, use them. In terminal 1
enter the token before you record. The input is hidden:

```bash
read -rsp 'SecObserve User API token: ' SO_API_TOKEN
printf '\n'
export SO_API_TOKEN
```

During the recording, run:

```bash
python3 scripts/scan_secobserve.py --upload
```

The script makes new SBOMs, Grype and Trivy reports **for both images** and
uploads them to the right products. Trivy runs in Docker. You do not need the
CLI in WSL. Falco comes from the newest `reports/falco-*/falco-alerts.jsonl`.
Check the printed path. It must point to the file from step 8. The `$falco_dir`
variable stays in terminal 4. To select the file by hand, run this there:

```bash
python3 scripts/scan_secobserve.py --upload \
  --falco-report "$falco_dir/falco-alerts.jsonl"
```

Use one of the two run options. The second terminal asks for the token with
hidden input if `SO_API_TOKEN` is not set there. The script prints its own
report folder and the API responses. If the upload fails, use `--upload-only`
with the path to the finished run, as shown in the README. Kubescape is read
from the newest `reports/**/kubescape-nsa.json`. To select a file, add
`--kubescape-report PATH`. For the new cluster, use the file from step 6.
Uploaded Kubescape findings go to product `FileBox-config` with service
`kubescape`.

In the web UI, compare the components and observations of the products. Open a
finding for `golang.org/x/text`. Check the severity, version and fix. In the
first run Grype found 13 High rows for vuln and 0 for safe. Show the current
result. 13 rows are not 13 unique CVEs.

In `FileBox-runtime`, open the `Terminal shell in container` event. It shows
scanner `Falco runtime adapter`, severity `Low`, original priority `Notice`,
time, command and Pod in the description and evidence. This uses our JSONL to
SARIF adapter because there is no built-in Falco parser. Each alert is
uploaded as its own file with a stable ID. A later log sample does not close
older events.

In `FileBox-config`, open the Kubescape findings. The scanner is
`Kubescape config adapter`. The product shows the failed controls from the
saved Kubescape report. Critical and High findings show as High. Medium shows
as Medium. Low shows as Low. The original control data stays in the result
properties.

Trivy in SecObserve is a direct Docker image scan. The Operator YAML and
Kubescape data stay separate in the run reports. Grype and Trivy can report
the same CVE. Do not add their counts. The two image products show the
comparison. This demo does not show an automatic move of old findings from one
product to `Resolved`.

## 10. End the recording

In terminal 1:

```bash
(
  set -eu
  : "${demo_dir:?Set demo_dir in this terminal first}"
  test -d "$demo_dir"
  kubectl --context kind-security-lab -n security-lab \
    get deployments -o yaml > "$demo_dir/deployments.yaml"
  kubectl --context kind-security-lab -n security-lab \
    get vulnerabilityreports -o yaml > "$demo_dir/operator-vulnerabilityreports.yaml"
  kubectl --context kind-security-lab -n security-lab \
    get configauditreports -o yaml > "$demo_dir/operator-configauditreports.yaml"
  date -Iseconds > "$demo_dir/finished-at.txt"
  ls -lh "$demo_dir"
)
unset SO_API_TOKEN
```

The main reports are in `$demo_dir`. The Falco event is in `$falco_dir` in
terminal 4. The SBOMs and import results are in the folder printed by the
script. Stop both `port-forward` commands with `Ctrl+C`. The cluster can stay
running after the demo.

What to say: "We compared the first FileBox and the fixed FileBox. We checked
image CVEs, fixed the resource limits and ran the config check again. Falco
found a test shell. The SBOMs, Grype and Trivy results, Falco event and
Kubescape findings are in SecObserve."

## If something fails

- `ErrImageNeverPull`: run `kind load docker-image` from step 3 again.
- `connection refused`: check that the Deployment is ready and the
  `port-forward` commands are running.
- No Trivy reports: check the scan Job and the database download. A ready
  operator does not mean the scan is done.
- No Falco alert: start the log record before the event. Use `exec -it`. Check
  the `falco` container. Do not filter out priority `Notice`.
- `trivy_demo: command not found`: define the function from step 7 in this
  terminal.
- `Permission denied` for `/operator-*.yaml`: `$demo_dir` is empty. Set the
  folder in this terminal with the block at the top of this file.
- Kubescape fails in `shortFormatResource`: use the JSON commands from step 6
  with `--view control --verbose=false`. Make the report again after a crash.
  Do not use an empty file.
- CPU or memory is still missing on safe: check `k8s/safe-deployment.yaml`.
  Run `kubectl --context kind-security-lab apply -f k8s/safe-deployment.yaml`
  and wait for the rollout. This replaces the Pod and clears its `emptyDir`.

```bash
kubectl --context kind-security-lab -n security-lab get pods
kubectl --context kind-security-lab -n trivy-system get pods,jobs
kubectl --context kind-security-lab -n trivy-system get events --sort-by=.lastTimestamp
kubectl --context kind-security-lab -n trivy-system \
  logs deployment/trivy-operator --tail=50
kubectl --context kind-security-lab -n falco get pods -o wide
kubectl --context kind-security-lab -n falco \
  logs daemonset/falco -c falco --tail=50
```

More help: [project results and limits](../README.md),
[kind](https://kind.sigs.k8s.io/docs/user/quick-start/),
[Kubernetes resources](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/),
[Falco Helm](https://falco.org/docs/setup/kubernetes/),
[Trivy report formats](https://trivy.dev/docs/latest/configuration/reporting/).
