# FileBox: пересборка кластера и видеодемонстрация

Все команды выполняются вручную в **Ubuntu/WSL2**, при запущенном Docker Desktop.
Порядок: сохранить старые результаты → пересоздать kind → развернуть FileBox →
восстановить Trivy и Falco → проверить исправления → загрузить Syft/Grype/Trivy/Falco в SecObserve.

**Шаг 2 удаляет кластер `security-lab`, его ресурсы и файлы FileBox в `emptyDir`.**
Отчёты в каталоге проекта сохранятся. SecObserve работает отдельно через Docker
Compose; пересоздание kind его не удаляет.

Подготовку и загрузку баз лучше выполнить до записи видео. Во время записи
покажите результаты шагов 3–7, событие Falco и импорт в SecObserve.
Основные команды выполняйте в одном терминале 1: переменная `demo_dir` нужна
до конца сценария. Терминалы 2 и 3 используются для `port-forward`, терминал 4 —
для записи логов Falco.

Если открыли другой терминал или продолжаете после перерыва, сначала задайте
каталог отчётов в этом терминале. Переменные Bash между независимыми терминалами
не переносятся. Этот блок создаёт новый каталог для продолжения:

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project
mkdir -p reports
demo_dir=$(mktemp -d "$PWD/reports/video-XXXXXXXX")
printf 'Отчёты текущего терминала: %s\n' "$demo_dir"
```

Чтобы продолжить в уже существующем каталоге, вместо `mktemp` присвойте
`demo_dir` его полный путь. Пустой `$demo_dir` превращает путь
`"$demo_dir/operator-vulnerabilityreports.yaml"` в `/operator-vulnerabilityreports.yaml`
и вызывает `Permission denied`; запуск через `sudo` здесь не нужен.

## 0. Проверить инструменты и создать папку отчётов

Нужны установленные `docker`, `kind`, `kubectl`, `helm`, `kubescape`, `syft`,
`grype` и `python3`.

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project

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
printf 'Отчёты этой демонстрации: %s\n' "$demo_dir"
date -Iseconds > "$demo_dir/started-at.txt"
```

Если команда не найдена или Docker недоступен, исправьте это перед продолжением.

## 1. Проверить лимиты safe и сохранить состояние старого кластера

В `k8s/safe-deployment.yaml` у контейнера `filebox` уже добавлен блок:

```yaml
          resources:
            requests:
              cpu: "100m"
              memory: "64Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
```

Посмотрите файл перед развёртыванием:

```bash
cat k8s/safe-deployment.yaml
```

`100m` — запрос 0,1 CPU, `500m` — лимит 0,5 CPU; лимит памяти — 256 MiB.
Это начальные значения для лаборатории. У `demo-vuln` ресурсов нет: он остаётся
исходным вариантом для сравнения с исправленным `demo-safe`.

Сохраните объекты и отчёты, если старый кластер ещё существует:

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

Проверьте сохранённые файлы. Если копирование завершилось ошибкой, разберитесь
с ней до удаления кластера. Ранее сохранённый исходный результат Kubescape:
[`reports/static-LkOepYGv/kubescape-nsa.txt`](reports/static-LkOepYGv/kubescape-nsa.txt).
В нём у обоих Deployment отсутствовали лимиты CPU и памяти.

## 2. Пересоздать кластер

Остановите старые `port-forward` и чтение логов через `Ctrl+C` в их терминалах.
Следующий блок выполняйте только при полной пересборке окружения:

```bash
(
  set -e
  kind delete cluster --name security-lab
  kind create cluster --name security-lab --wait 180s
  kubectl --context kind-security-lab get nodes
)
```

Ожидается узел со статусом `Ready`.

## 3. Собрать и развернуть обе версии FileBox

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

Оба Deployment должны быть готовы. `imagePullPolicy: Never` требует загрузки
образов в kind до запуска Pod.

Покажите применённые ресурсы и защитные настройки:

```bash
kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,CPU_REQUEST:.spec.template.spec.containers[0].resources.requests.cpu,CPU_LIMIT:.spec.template.spec.containers[0].resources.limits.cpu,MEMORY_REQUEST:.spec.template.spec.containers[0].resources.requests.memory,MEMORY_LIMIT:.spec.template.spec.containers[0].resources.limits.memory'

kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,UID:.spec.template.spec.securityContext.runAsUser,READONLY_ROOT:.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem,PRIVILEGE_ESCALATION:.spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation'
```

Ожидается: у safe `100m`, `500m`, `64Mi`, `256Mi`; у vuln — `<none>`.
У обеих версий UID `65532`, read-only root filesystem и запрет повышения привилегий.

Что сказать: «`demo-safe` — исправленная версия `demo-vuln`. В ней удалена
устаревшая зависимость, добавлены проверки входных данных и ограничения ресурсов.
Обе версии развёрнуты рядом для сравнения».

## 4. Восстановить Trivy Operator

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

Первое сканирование может занять несколько минут: готовность оператора ещё не
означает готовность отчётов. Повторяйте следующие команды до появления результатов:

```bash
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
  -o 'custom-columns=IMAGE:.report.artifact.tag,CRITICAL:.report.summary.criticalCount,HIGH:.report.summary.highCount,UNKNOWN:.report.summary.unknownCount,UPDATED:.report.updateTimestamp'

kubectl --context kind-security-lab -n security-lab get configauditreports \
  -o 'custom-columns=NAME:.metadata.name,HIGH:.report.summary.highCount,MEDIUM:.report.summary.mediumCount,LOW:.report.summary.lowCount'
```

Сохраните полные отчёты. Имена ReplicaSet после пересборки меняются, поэтому
команды получают все отчёты namespace без жёстко заданных хешей:

```bash
(
  set -eu
  : "${demo_dir:?Сначала задайте demo_dir в текущем терминале}"
  test -d "$demo_dir"
  kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
    -o yaml > "$demo_dir/operator-vulnerabilityreports.yaml"
  kubectl --context kind-security-lab -n security-lab get configauditreports \
    -o yaml > "$demo_dir/operator-configauditreports.yaml"

  less "$demo_dir/operator-vulnerabilityreports.yaml"
)
```

В `less`: `/golang.org/x/text` — поиск, `n` — следующее совпадение, `q` — выход.
Покажите компонент, установленную версию, CVE, severity и fixedVersion.
Завершённые scan Job удаляются; их отсутствие после проверки нормально.

Числа зависят от базы. В сохранённом исходном запуске Operator показал у vuln
2 HIGH и 10 UNKNOWN, у safe — 0 HIGH и 8 UNKNOWN. Режим `rootfs` захватывает
также бинарник сканера: общие UNKNOWN разобраны в README. На видео используйте
фактический результат и не считайте UNKNOWN низким риском.

## 5. Восстановить Falco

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

## 6. Повторить Kubescape: подтвердить исправление ресурсов

Терминал 1. Сначала сохраните проверки лимитов в JSON, затем полный NSA-отчёт.
В Kubescape `v4.0.21` подробная таблица может падать с
`panic: interface conversion: interface {} is nil, not string` в
`shortFormatResource`. Поэтому задаём JSON, вид `control` и выключаем verbose.
Сообщение об успехе выводится только после завершения команды и проверки JSON:

```bash
(
  set -euo pipefail
  : "${demo_dir:?Сначала задайте demo_dir в текущем терминале}"
  test -d "$demo_dir"
  kubescape scan control C-0270,C-0271 \
    --kube-context kind-security-lab \
    --include-namespaces security-lab \
    --keep-local --view control --verbose=false --format json \
    --output "$demo_dir/kubescape-cpu-memory.json"
  python3 -m json.tool "$demo_dir/kubescape-cpu-memory.json" > /dev/null
  printf 'Проверенный JSON: %s\n' "$demo_dir/kubescape-cpu-memory.json"

  kubescape scan framework nsa \
    --kube-context kind-security-lab \
    --include-namespaces security-lab \
    --keep-local --view control --verbose=false --format json \
    --output "$demo_dir/kubescape-nsa.json"
  python3 -m json.tool "$demo_dir/kubescape-nsa.json" > /dev/null
  printf 'Проверенный JSON: %s\n' "$demo_dir/kubescape-nsa.json"
)

kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,CPU_LIMIT:.spec.template.spec.containers[*].resources.limits.cpu,MEMORY_LIMIT:.spec.template.spec.containers[*].resources.limits.memory'
```

Последняя команда показывает значения лимитов живых Deployment; verdict проверок
находится в JSON Kubescape. Предупреждение `failed to get CRD security exceptions`
означает, что CRD исключений не установлен: сканер продолжает с основными
исключениями. Это отдельное предупреждение, а не причина падения таблицы.
Файл нулевой длины после `panic` не является готовым отчётом.

Ожидается: у `demo-safe` проверки `C-0270` и `C-0271` пройдены, у `demo-vuln`
остаются замечания. Это проверка живого кластера после применения исправленного
манифеста. Остальные замечания NSA, например к RBAC kind, разбираются отдельно.
Если отчёт помечен `degraded` или есть пропущенные проверки, укажите это при показе.

Что сказать: «В исходном отчёте оба Deployment не имели лимитов. Я добавил
requests и limits в safe, развернул приложение заново и повторил проверку.
Результат показывает, устранены ли именно эти два замечания».

## 7. Показать работу приложения и прямое сканирование образов

В терминале 2 оставьте работающим:

```bash
kubectl --context kind-security-lab -n security-lab \
  port-forward --address 127.0.0.1 service/demo-vuln 8081:8080
```

В терминале 3:

```bash
kubectl --context kind-security-lab -n security-lab \
  port-forward --address 127.0.0.1 service/demo-safe 8082:8080
```

В терминале 1:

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
cmp "$demo_dir/hello.txt" "$demo_dir/downloaded.txt" && printf 'Содержимое совпадает\n'

curl -sS --max-time 10 -w '\nHTTP %{http_code}\n' \
  -F "file=@$demo_dir/hello.txt" -F 'name=report:final.txt' \
  http://127.0.0.1:8082/upload
```

Ожидается успешная работа обычного файла и HTTP `400` / `invalid file name`
для недопустимого имени. В браузере доступны `http://127.0.0.1:8081/` и
`http://127.0.0.1:8082/`.

Для независимого сканирования Docker-образов определите функцию в терминале 1.
Она заменяет установку Trivy CLI в WSL; загрузку базы лучше выполнить до записи:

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
  printf '%s: код проверки %s\n' "$variant" "$scan_exit"
done

trivy_demo config --quiet ./k8s
```

При наличии HIGH/CRITICAL ожидается код `1`, при их отсутствии — `0`.
Смотрите также сообщения об ошибках: один код не подтверждает успешное сканирование.
Замечания об отсутствии CPU/memory requests и limits должны исчезнуть для safe.
Проверка CVE не проверяет исправление ошибок HTTP-логики приложения.

## 8. Вызвать и сохранить runtime-алерт Falco

В терминале 4 начните запись **до запуска оболочки**:

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project
mkdir -p reports
falco_dir=$(mktemp -d "$PWD/reports/falco-XXXXXXXX")
printf 'Логи Falco: %s\n' "$falco_dir"

kubectl --context kind-security-lab -n falco \
  logs -f -l app.kubernetes.io/name=falco -c falco \
  --since=30s --tail=-1 --max-log-requests=10 \
  | tee "$falco_dir/falco.log"
```

В терминале 1 откройте оболочку уязвимого контейнера:

```bash
kubectl --context kind-security-lab -n security-lab \
  exec -it deployment/demo-vuln -c filebox -- /bin/sh
```

Внутри контейнера:

```sh
id
exit
```

Дождитесь `Terminal shell in container` в терминале 4 и остановите чтение логов
через `Ctrl+C`. В том же терминале 4 сохраните выбранные JSON-события:

```bash
grep -E '^[[:space:]]*\{.*"rule"[[:space:]]*:[[:space:]]*"Terminal shell in container"' \
  "$falco_dir/falco.log" > "$falco_dir/falco-alerts.jsonl"

wc -l "$falco_dir/falco-alerts.jsonl"
python3 -m json.tool --json-lines "$falco_dir/falco-alerts.jsonl"
```

Покажите правило, время, priority, команду, UID, namespace и Pod.
Приоритет этого правила — `Notice`; это обнаружение запуска shell,
а не подтверждение эксплуатации CVE. Falco формирует алерт, автоматически
процесс не блокирует. В safe-образе `scratch` оболочки `/bin/sh` нет.

## 9. Syft, Grype, Trivy и Falco → SecObserve

SecObserve установлен отдельно. При необходимости запустите существующий Compose
до записи и дождитесь доступности веб-интерфейса:

```bash
(
  cd ~/security-tools/secobserve || exit 1
  docker compose up -d
  docker compose ps
)
```

Откройте `http://secobserve.localhost`. Нужны продукты `FileBox-vuln`,
`FileBox-safe` и `FileBox-runtime`, а также **User API token** с правами импорта во все три.
Если они уже созданы, используйте существующие. В терминале 1 введите токен
до записи видео; ввод скрыт:

```bash
read -rsp 'SecObserve User API token: ' SO_API_TOKEN
printf '\n'
export SO_API_TOKEN
```

Во время записи запустите:

```bash
python3 scripts/scan_secobserve.py --upload
```

Скрипт создаёт свежие SBOM, отчёты Grype и Trivy **для обоих образов** и загружает их
в соответствующие продукты. Trivy запускается через Docker, установка CLI в WSL
не нужна. Falco берётся из последнего по времени изменения
`reports/falco-*/falco-alerts.jsonl`: проверьте напечатанный путь, он должен
указывать на запись шага 8. Переменная `$falco_dir` остаётся в терминале 4;
для явного выбора файла можно выполнить команду там:

```bash
python3 scripts/scan_secobserve.py --upload \
  --falco-report "$falco_dir/falco-alerts.jsonl"
```

Используйте один из двух вариантов запуска. Во втором терминале токен будет
запрошен скрыто, если `SO_API_TOKEN` там не задан. Скрипт напечатает отдельный каталог
`reports/secobserve-...` и ответы API. При ошибке отправки используйте
`--upload-only` с путём к завершённому запуску, как описано в README.

В интерфейсе сравните компоненты и observations продуктов, откройте находку
по `golang.org/x/text`: severity, версию и исправление. В предыдущем запуске
Grype было 13 High-совпадений у vuln и 0 у safe; показывайте текущий результат.
13 совпадений не означают 13 уникальных CVE.

В `FileBox-runtime` откройте событие `Terminal shell in container`: scanner
`Falco runtime adapter`, severity `Low`, исходный priority `Notice`, время,
команда и Pod в описании/evidence. Это наш JSONL → SARIF адаптер; отдельного
штатного Falco-парсера нет. Каждый алерт загружается отдельным файлом со стабильным
ID, поэтому следующий отрывок логов не закрывает предыдущие события.

Trivy в SecObserve — прямой скан Docker-образов; Operator YAML и Kubescape
сохраняются отдельно в отчётах сценария. Находки Grype/Trivy могут пересекаться,
не складывайте их счётчики. Два продукта образов дают сравнение версий;
автоматический переход находок одного продукта в `Resolved` здесь не демонстрируется.

## 10. Завершить запись

В терминале 1:

```bash
(
  set -eu
  : "${demo_dir:?Сначала задайте demo_dir в текущем терминале}"
  test -d "$demo_dir"
  kubectl --context kind-security-lab -n security-lab \
    get deployments -o yaml > "$demo_dir/deployments.yaml"
  kubectl --context kind-security-lab -n security-lab \
    get vulnerabilityreports -o yaml > "$demo_dir/operator-vulnerabilityreports.yaml"
  kubectl --context kind-security-lab -n security-lab \
    get configauditreports -o yaml > "$demo_dir/operator-configauditreports.yaml"
  date -Iseconds > "$demo_dir/finished-at.txt"
  ls -lh "$demo_dir"
  explorer.exe "$(wslpath -w "$demo_dir")"
)
unset SO_API_TOKEN
```

Отчёты основного сценария находятся в `$demo_dir`, событие — в `$falco_dir`
терминала 4, SBOM и результаты импорта — в каталоге, напечатанном скриптом.
Остановите оба `port-forward` через `Ctrl+C`. Кластер после демонстрации остаётся
работать.

Что сказать: «Сравнили исходный и исправленный FileBox. Проверили CVE образов,
исправили лимиты ресурсов и повторили проверку конфигурации. Falco обнаружил
контролируемый запуск оболочки. SBOM, результаты Grype/Trivy и событие Falco
доступны в SecObserve».

## Если что-то не получилось

- `ErrImageNeverPull`: повторите `kind load docker-image` из шага 3.
- `connection refused`: проверьте готовность Deployment и работающие `port-forward`.
- Нет отчётов Trivy: проверьте scan Job и загрузку базы; готовность оператора
  не равна завершённому сканированию.
- Нет алерта Falco: начните чтение логов до события, используйте `exec -it`,
  проверьте контейнер `falco` и не отфильтровывайте priority `Notice`.
- `trivy_demo: command not found`: определите функцию из шага 7 в этом терминале.
- `Permission denied` для `/operator-*.yaml`: `$demo_dir` пуст; задайте каталог
  в текущем терминале блоком из начала файла.
- Kubescape падает в `shortFormatResource`: используйте JSON-команды шага 6
  с `--view control --verbose=false`; пустой файл после panic нужно пересоздать сканированием.
- CPU/memory всё ещё не заданы у safe: проверьте `k8s/safe-deployment.yaml`,
  повторите `kubectl --context kind-security-lab apply -f k8s/safe-deployment.yaml`
  и дождитесь rollout. Это заменит Pod и очистит его `emptyDir`.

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

Справка: [результаты и ограничения проекта](README.md),
[kind](https://kind.sigs.k8s.io/docs/user/quick-start/),
[ресурсы Kubernetes](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/),
[Falco Helm](https://falco.org/docs/setup/kubernetes/),
[форматы Trivy](https://trivy.dev/docs/latest/configuration/reporting/).
