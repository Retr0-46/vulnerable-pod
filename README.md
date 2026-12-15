# FileBox: container security lab

Учебное HTTP-приложение на Go для демонстрации сканирования контейнеров,
hardening Kubernetes-приложения и обнаружения runtime-событий с Falco.

В проекте две версии одного сервиса:

- `demo-vuln` — намеренно уязвимая версия;
- `demo-safe` — версия с исправлениями тех же проблем.

Обе версии имеют одинаковые маршруты: `/`, `/upload`, `/download`, `/files`,
`/unzip`, `/version` и `/healthz`.

## Модель угроз

Приложение предназначено только для изолированной лаборатории. В нём пока нет
аутентификации, авторизации, TLS, шифрования файлов, антивирусной проверки,
rate limiting и пользовательских квот. Эти функции не входят в текущий этап.

## Уязвимости `demo-vuln`

### Path traversal при загрузке

Поле `name` напрямую передаётся в `filepath.Join(uploadDir, name)`. Имя вроде
`../../outside.txt` может выйти из каталога загрузок и привести к записи файла
за его пределами.

### Path traversal при скачивании

Параметр `file` из query string также напрямую объединяется с `uploadDir`.
Запрос с `../../../../etc/passwd` может обратиться к файлу за пределами
хранилища. `http.ServeFile` не исправляет эту ошибку, потому что опасный путь
приходит из query-параметра.

### Zip Slip

Имя каждой записи ZIP контролируется отправителем. Вызов
`filepath.Join(dest, f.Name)` без проверки позволяет записи `../../outside.txt`
выйти из каталога распаковки и перезаписать произвольный файл.

### Zip bomb и неограниченная распаковка

Уязвимая версия не ограничивает размер архива, количество записей, размер одной
записи и общий распакованный размер. Маленький сжатый архив может потребовать
много диска и CPU при распаковке.

### Неограниченные HTTP-запросы

`ParseMultipartForm(32 << 20)` ограничивает только часть данных в памяти. Всё
тело запроса не ограничивается, поэтому большой upload может привести к
чрезмерному расходу диска и ресурсов процесса.

### Отсутствие таймаутов HTTP-сервера

`http.ListenAndServe` запускается без `ReadHeaderTimeout`, `ReadTimeout`,
`WriteTimeout` и `IdleTimeout`. Медленный клиент может долго удерживать
соединение и занимать ресурсы сервера.

### Range-based нагрузка

`http.ServeFile` получает исходный заголовок `Range`. Для сервиса, которому не
нужны byte ranges, сложные multipart-range запросы создают лишнюю нагрузку.

### Устаревшая Go-зависимость

`demo-vuln/go.mod` закрепляет `golang.org/x/text v0.3.5`, а `/version` вызывает
`language.Parse`, чтобы зависимость попала в бинарник и контейнерный SBOM.

Эта версия находится в диапазоне `GO-2021-0113` / `CVE-2021-38561`; исправление
появилось в `v0.3.7`. Важно различать наличие CVE в образе и реальную
достижимость уязвимого поведения приложения.

### Раскрытие списка файлов

Маршрут `/files` без аутентификации возвращает имена файлов. Это раскрывает
информацию о содержимом и структуре хранилища.

## Исправления в `demo-safe`

| Проблема | Исправление |
|---|---|
| Traversal при upload | Разрешаются только простые имена одного файла. Отклоняются абсолютные пути, `..`, разделители, control characters и скрытые имена. Проверяется containment внутри upload directory. |
| Traversal при download | Используется та же проверка имени и containment-проверка; скачиваются только regular files. |
| Symlink | Скачивание проверяет `os.Lstat`; загрузка выполняется во временный файл `0600` с последующим атомарным `rename`. |
| Zip Slip | Нормализуются имена ZIP-записей; абсолютные пути, `..`, Windows drive prefix и выход из extraction directory отклоняются. Symlink-записи запрещены. |
| Zip bomb | Ограничены архив `50 MiB`, `1000` записей, запись `25 MiB` и фактический общий распакованный размер `100 MiB`. |
| Большие multipart-запросы | Используются `http.MaxBytesReader` для тела запроса и `io.LimitReader` для файла. |
| Slowloris-подобная нагрузка | Используется явный `http.Server` с header, read, write и idle timeouts. |
| Range-нагрузка | Заголовок `Range` удаляется перед `http.ServeContent`. |
| CVE в `x/text` | Safe-версия не использует внешнюю зависимость и собирается только со стандартной библиотекой Go. |
| Ошибка при распаковке | Незавершённый extraction directory удаляется; файлы сначала пишутся во временный файл. |

## Ограничения safe-версии

`demo-safe` не является production-ready файловым сервисом:

- `/files` всё ещё показывает имена файлов для демонстрации;
- нет пользователей, ACL и аутентификации;
- нет TLS и шифрования данных на диске;
- нет проверки файлов на malware;
- нет rate limiting и per-user quota;
- используется локальный каталог, а не защищённое persistent storage.

Эти пункты нужно указать в итоговом отчёте как оставшиеся ограничения.

## Запуск в WSL2

Требуется Go 1.20 или новее.

Уязвимая версия:

```bash
cd demo-vuln
go run .
```

Безопасная версия:

```bash
cd demo-safe
go run .
```

Обе версии по умолчанию слушают `http://localhost:8080`, поэтому параллельно
их нужно будет запускать на разных портах после добавления конфигурации порта.

Пример загрузки:

```bash
curl -F 'file=@example.txt' -F 'name=example.txt' \
  http://localhost:8080/upload
```

Проверка traversal в safe-версии:

```bash
curl -F 'file=@example.txt' -F 'name=../outside.txt' \
  http://localhost:8080/upload
```

Ожидаемый результат для safe-версии — HTTP `400` и `invalid file name`.

## Запуск в Kubernetes через WSL2 и kind

Пример рассчитан на Ubuntu в WSL2 (`x86_64`) и Docker Desktop с включёнными
`Use the WSL 2 based engine` и `Resources > WSL Integration > Ubuntu`.
Все команды ниже выполняются в терминале Ubuntu. Сначала проверьте Docker:

```bash
docker version
```

Нужны `kubectl` и `kind`. Если `kubectl` ещё не установлен, используйте
[официальную инструкцию Kubernetes](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/).
Установка `kind` для Linux `amd64`:

```bash
curl -Lo kind https://kind.sigs.k8s.io/dl/v0.33.0/kind-linux-amd64
chmod +x kind
sudo install kind /usr/local/bin/kind
rm kind
kind version
```

Создайте кластер и проверьте подключение:

```bash
kind create cluster --name security-lab
kubectl cluster-info --context kind-security-lab
kubectl get nodes
```

Из корня проекта соберите образы, загрузите их в узлы kind и примените манифесты:

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project
docker build -t filebox:vuln ./demo-vuln
docker build -t filebox:safe ./demo-safe
kind load docker-image filebox:vuln filebox:safe --name security-lab
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/
kubectl -n security-lab wait --for=condition=Ready pod --all --timeout=120s
kubectl -n security-lab get pods,services
```

Манифесты используют `imagePullPolicy: Never`: если пропустить `kind load
docker-image`, Pod не найдут локальные образы на узлах кластера. При повторной
сборке образов с теми же тегами загрузите их снова и перезапустите Deployment.

Откройте два отдельных терминала Ubuntu и оставьте следующие команды запущенными:

```bash
# Терминал 1: уязвимая версия
kubectl -n security-lab port-forward service/demo-vuln 8081:8080
```

```bash
# Терминал 2: безопасная версия
kubectl -n security-lab port-forward service/demo-safe 8082:8080
```

В третьем терминале проверьте, какой сервис отвечает на каждом локальном порту:

```bash
curl http://127.0.0.1:8081/version  # filebox 0.1.0
curl http://127.0.0.1:8082/version  # filebox 0.1.0-safe
```

Это ожидаемый результат. Оба контейнера слушают порт `8080` внутри своих Pod,
но Service `demo-vuln` выбирает Pod с меткой `variant: vuln`, а Service
`demo-safe` — с меткой `variant: safe`. Локальные порты `8081` и `8082`
различают два подключения `port-forward`. Для отправки файла в нужную версию
укажите соответствующий порт в URL `/upload`.

Файлы размещаются в `emptyDir` и теряются при удалении Pod. Применение
`k8s/network-policy.yaml` зависит от сетевого плагина кластера: само наличие
объекта NetworkPolicy не гарантирует фильтрацию трафика.

## Trivy Operator в kind

Команды выполняются в Ubuntu/WSL2 из корня проекта после развёртывания обоих
Deployment. Нужен Helm 3; установка описана в [официальной документации
Helm](https://helm.sh/docs/intro/install/). Конфигурация лаборатории находится
в `helm/trivy-values.yaml`. Она ограничивает работу оператора namespace
`security-lab` и выбирает `rootfs`: в этом режиме Trivy находит зависимости
в собранном Go-бинарнике ([описание сканирования Go в Trivy](https://trivy.dev/docs/latest/coverage/language/golang/)).
В испробованном режиме `filesystem` отчёты
создавались, но уязвимости `golang.org/x/text` в бинарнике не обнаруживались.

```bash
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update
helm upgrade --install trivy-operator aqua/trivy-operator \
  --version 0.39.0 \
  --namespace trivy-system --create-namespace \
  -f helm/trivy-values.yaml
kubectl -n trivy-system rollout status deployment/trivy-operator
```

`runAsUser: 0` относится только к сканирующим Job: для `rootfs` им нужен
доступ на чтение файлов контейнера. Основные Pod FileBox по-прежнему работают
от UID `65532`. Дополнительный `emptyDir` монтируется в `/app/data`, потому
что Dockerfile задаёт `TMPDIR=/app/data`: без доступного для записи каталога
сканирование завершалось ошибкой `permission denied`.

Первый запуск создаёт Job в `trivy-system`; init-контейнер каждого Job
скачивает базу уязвимостей размером около 147 MiB. Пока Pod находится в
`Init:1/2`, отсутствие `VulnerabilityReport` нормально. После завершения Job
они удаляются, а отчёты остаются в `security-lab`:

```bash
kubectl -n trivy-system get jobs,pods
kubectl -n security-lab get vulnerabilityreports \
  -o custom-columns=NAME:.metadata.name,HIGH:.report.summary.highCount,UNKNOWN:.report.summary.unknownCount
kubectl -n security-lab get vulnerabilityreports -o yaml
```

В проверенном запуске у `demo-vuln` было `HIGH=2`: это
`CVE-2021-38561` и `CVE-2022-32149` для `golang.org/x/text v0.3.5`.
Ещё две CVE этой зависимости получили в отчёте оператора серьёзность
`UNKNOWN`. У `demo-safe` было `HIGH=0`. Числа зависят от состояния базы
уязвимостей, поэтому для сравнения смотрите также `resource`, `installedVersion`
и `vulnerabilityID` в YAML-отчёте.

У режима `rootfs` есть ограничение: он сканирует весь файловый слой Job,
включая скопированный туда бинарник самого Trivy. В проверенном запуске
дополнительные находки `UNKNOWN` по `golang.org/x/net` и `stdlib` относились
к этому сканеру (в отчёте фигурировал Go `1.27.4`), а не к FileBox,
собранному Go `1.27.5`. Для независимой проверки именно образа можно запустить
Trivy через Docker:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  mirror.gcr.io/aquasec/trivy:0.77.0 \
  image --scanners vuln --list-all-pkgs \
  --db-repository mirror.gcr.io/aquasec/trivy-db \
  filebox:vuln
```

Если меняете Helm values после первого сканирования, обновите релиз,
перезапустите только оператор и удалите старые отчёты ReplicaSet, чтобы он
создал новые. Перезапуск Kubernetes и FileBox для этого не нужен:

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

## Falco: обнаружение и сохранение runtime-событий

Falco наблюдает за системными вызовами на узлах Kubernetes и формирует алерты
при совпадении с правилами. В этой лаборатории проверено обнаружение запуска
интерактивной оболочки в контейнере FileBox: правило `Terminal shell in container`
с приоритетом `Notice`. Это контролируемое административное действие, отмеченное
политикой наблюдения. Проверки Trivy и Falco дополняют друг друга: первая
проверяет известные CVE компонентов и конфигурацию, вторая — поведение процессов
во время выполнения.

### Установка и проверка

Команды выполняются в Ubuntu/WSL2 для существующего кластера `kind-security-lab`.
Используется Helm chart `9.2.2` с Falco `0.45.2` и драйвером `modern_ebpf`.
Драйвер требует поддержки BPF ring buffer и BTF ядром Linux на узле; успешная
установка Helm-релиза должна быть дополнена проверкой готовности Pod и получением
тестового алерта. Совместимость зависит от ядра и конфигурации окружения.
Справка: [установка через Helm](https://falco.org/docs/setup/kubernetes/),
[требования modern eBPF](https://falco.org/docs/concepts/event-sources/kernel/#requirements).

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

Chart разворачивает Falco как DaemonSet на узлах кластера. Дождитесь успешного
rollout и готовности всех контейнеров Pod. JSON-вывод включён для сохранения
событий и дальнейшего анализа.

### Запись логов — терминал 1

Начните запись до вызова тестового события:

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project
mkdir -p reports
falco_dir=$(mktemp -d "$PWD/reports/falco-XXXXXXXX")
printf 'Папка записи: %s\n' "$falco_dir"

kubectl --context kind-security-lab -n falco \
  logs -f -l app.kubernetes.io/name=falco -c falco \
  --since=30s --tail=-1 --max-log-requests=10 \
  | tee "$falco_dir/falco.log"
```

`tee` одновременно показывает вывод и сохраняет его в `falco.log`. Селектор
выбирает Falco Pod на всех узлах; лимит одновременных запросов здесь рассчитан
на лабораторный кластер до 10 узлов. Для каждой записи создаётся отдельная папка.
Оставьте команду работающей; переменная `falco_dir` понадобится после остановки
записи в этом же терминале.

### Вызов контролируемого события — терминал 2

Откройте оболочку в работающем контейнере `demo-vuln`:

```bash
kubectl --context kind-security-lab -n security-lab \
  exec -it deployment/demo-vuln -c filebox -- /bin/sh
```

Внутри контейнера выполните:

```sh
id
exit
```

Правило срабатывает на запуск оболочки с подключённым терминалом, поэтому
флаг `-t` важен. Команда `id` показывает пользователя процесса. В `demo-vuln`
на основе Alpine есть `/bin/sh`; в safe-образе на основе `scratch` оболочки нет.
Определение правила доступно в
[стандартном наборе Falco](https://github.com/falcosecurity/rules/blob/main/rules/falco_rules.yaml).

### Сохранение и просмотр алерта — терминал 1

Дождитесь строки с `Terminal shell in container`, затем остановите запись через
`Ctrl+C`. Это завершает чтение логов; Falco продолжает работать в кластере.
Выделите алерты этого правила в отдельный JSONL-файл:

```bash
grep -E '^[[:space:]]*\{.*"rule"[[:space:]]*:[[:space:]]*"Terminal shell in container"' \
  "$falco_dir/falco.log" \
  > "$falco_dir/falco-alerts.jsonl"

wc -l "$falco_dir/falco-alerts.jsonl"
python3 -m json.tool --json-lines "$falco_dir/falco-alerts.jsonl"

explorer.exe "$(wslpath -w "$falco_dir")"
```

`falco.log` содержит весь записанный вывод, а `falco-alerts.jsonl` — отобранные
JSON-алерты, по одному на строку. В Проводнике откроется папка записи внутри
`C:\Users\Retr046\Desktop\NCS\project\reports`.

### Зафиксированный результат

15 декабря 2026 года сохранён один алерт. Артефакты:
[исходный лог](reports/falco-1nAgR5at/falco.log) и
[алерт в JSONL](reports/falco-1nAgR5at/falco-alerts.jsonl).

| Поле | Значение в сохранённом событии | Значение для анализа |
|---|---|---|
| `time` | `2026-12-15T17:34:01.616491058Z` | Время события в UTC (20:34:01 МСК) |
| `rule` | `Terminal shell in container` | Сработавшее правило |
| `priority` | `Notice` | Приоритет алерта Falco |
| `source` | `syscall` | Событие получено из системных вызовов |
| `output_fields.evt.type` | `execve` | Запуск процесса |
| `output_fields.proc.cmdline` | `sh` | Командная строка процесса |
| `output_fields.proc.exepath` | `/bin/busybox` | Исполняемый файл оболочки в Alpine |
| `output_fields.proc.tty` | `34816` | Подключён терминал |
| `output_fields.user.uid` | `65532` | Процесс работает от пользователя приложения |
| `output_fields.k8s.ns.name` | `security-lab` | Namespace приложения |
| `output_fields.k8s.pod.name` | `demo-vuln-89ff797c7-8wmfb` | Pod, в котором запущена оболочка |
| `output_fields.container.id` | `171ca4100951` | Идентификатор контейнера |

Событие подтверждает обнаружение интерактивного запуска `sh` в контейнере
FileBox. Приоритет `Notice` относится к правилу Falco; CVSS/CVE оцениваются
отдельно в отчётах Trivy. Само открытие оболочки разрешённым оператором
не является доказательством компрометации. Falco в этой конфигурации формирует
уведомление и автоматически не блокирует процесс.

### Если алерт не появился

Проверьте готовность Falco и приложения, затем логи и события установки:

```bash
kubectl --context kind-security-lab -n security-lab get pods
kubectl --context kind-security-lab -n falco get pods -o wide
kubectl --context kind-security-lab -n falco \
  logs -l app.kubernetes.io/name=falco -c falco --tail=100
kubectl --context kind-security-lab -n falco get events --sort-by=.lastTimestamp
```

Проверьте, что запись логов началась до `kubectl exec -it` и в Helm включён
`falco.json_output=true`. У правила приоритет `Notice`: фильтр только по
`Warning` исключит его из вывода. Метаданные Kubernetes зависят от работы
коллектора; в сохранённом алерте namespace, Pod и контейнер определены.
Алерты Falco читаются из логов контейнера `falco`; `kubectl get events`
показывает события Kubernetes и помогает диагностировать запуск Pod.

## Проверка safe-версии

```bash
cd demo-safe
go test ./...
go vet ./...
```

## Автоматические тесты

Запустите `./tests/run.sh` из корня репозитория. Набор проверяет HTTP API обеих версий и защиту путей в `demo-safe`. [Запуск и покрытие тестов](tests/README.md)

## Следующие этапы

Trivy-отчёты обеих версий сохранены в [safe](reports/trivy-safe.yaml) и
[vuln](reports/trivy-vuln.yaml). Falco установлен, контролируемое runtime-событие
получено и сохранено в [JSONL](reports/falco-1nAgR5at/falco-alerts.jsonl).

1. Запустить Kubescape, Syft и Grype.
2. Импортировать поддерживаемые отчёты в SecObserve.
3. Оформить сравнение результатов уязвимой и безопасной версий и анализ
   зафиксированного runtime-события.
