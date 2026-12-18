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
cd "$(git rev-parse --show-toplevel)"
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
cd "$(git rev-parse --show-toplevel)"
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
the `reports` folder in the project.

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

## Kubescape, Syft и Grype: статический анализ

Для дополнительной проверки сохранён набор отчётов из одного запуска инструментов.
Kubescape проверяет конфигурацию Kubernetes, Syft строит SBOM образов, а Grype
сопоставляет компоненты SBOM с базой известных уязвимостей. Версии инструментов
и идентификаторы образов сохранены в
[`reports/static-LkOepYGv/tool-versions.txt`](reports/static-LkOepYGv/tool-versions.txt)
и [`reports/static-LkOepYGv/images.json`](reports/static-LkOepYGv/images.json).

### Kubescape

NSA-CISA scan выполнен для контекста `kind-security-lab` и namespace
`security-lab`. Итог: 17 контролей пройдены, 4 провалены, 5 пропущены;
compliance score — `72.22%`, coverage — `83.31%`. Отчёт помечен как
`degraded`, поэтому показатель нельзя трактовать как полную проверку кластера.
Полные результаты: [JSON](reports/static-LkOepYGv/kubescape-nsa.json) и
[текстовый отчёт](reports/static-LkOepYGv/kubescape-nsa.txt).

В первом статическом отчёте два замечания уровня High относились к обоим
Deployment:

| Контроль | Ресурсы в старом отчёте | Причина |
|---|---|---|
| `C-0270` | `demo-vuln`, `demo-safe` | Не задан `resources.limits.cpu` |
| `C-0271` | `demo-vuln`, `demo-safe` | Не задан `resources.limits.memory` |

Этот снимок сделан до добавления лимитов в `demo-safe`. После правки
`k8s/safe-deployment.yaml` повторная проверка сохранена в
[`reports/resources-retest-vQPqoC5P/cpu-memory.json`](reports/resources-retest-vQPqoC5P/cpu-memory.json).
В ней `demo-safe` проходит `C-0270` и `C-0271`, а `demo-vuln` всё ещё
проваливает оба контроля. Старый JSON оставлен как история первого запуска.

Защитные настройки контейнеров прошли: запуск без root, запрет повышения
привилегий, read-only root filesystem, сброс capabilities и отключение
автоматического монтирования токена ServiceAccount. Проверка NetworkPolicy
также пройдена; наличие политики не подтверждает фильтрацию трафика сетевым
плагином без отдельной проверки.

Ещё два контроля уровня Medium относятся к встроенным RBAC-группам
`kubeadm:cluster-admins` и `system:masters`, связанным с ролью `cluster-admin`.
Kubescape отмечает широкие права, включая возможность выполнять команды в Pod.
Это свойство учебного kind-кластера, а не отдельная настройка FileBox.
Для `system:masters` в отчёте отмечены системные исключения `w/exceptions`.

Пять контролей пропущены: CLI не получил данные облачного провайдера и
Kubelet (`C-0066`–`C-0070`). Их отсутствие в отчёте не означает, что эти
настройки безопасны; для host-проверок нужен Kubescape Operator.

### Syft

Syft обнаружил в `filebox:vuln` 19 компонентов: 16 пакетов Alpine и 3 Go-модуля.
В состав попал `golang.org/x/text v0.3.5`, а также `stdlib go1.27.5`.
В `filebox:safe` обнаружены только 2 Go-модуля: собственный модуль с версией
`UNKNOWN` и `stdlib go1.27.5`. Это соответствует сборке safe-образа на `scratch`
без внешней зависимости `x/text`.

Сохранённые SBOM:

- [Syft JSON vuln](reports/static-LkOepYGv/syft-vuln.json) и
  [CycloneDX vuln](reports/static-LkOepYGv/sbom-vuln.cdx.json);
- [Syft JSON safe](reports/static-LkOepYGv/syft-safe.json) и
  [CycloneDX safe](reports/static-LkOepYGv/sbom-safe.cdx.json).

### Grype

Grype сканировал именно созданные Syft SBOM. Использованная база валидна,
схема `v6.1.10`, время сборки базы — `2026-12-15T06:25:18Z`; сведения сохранены
в [grype-db.json](reports/static-LkOepYGv/grype-db.json).

Для `filebox:vuln` получено 13 строк совпадений уровня High, без Critical и
без подавленных результатов. Это 7 уникальных уязвимостей: четыре относятся к
`golang.org/x/text v0.3.5`, ещё три — к BusyBox. Каждая CVE BusyBox
сопоставлена с пакетами `busybox`, `busybox-binsh` и `ssl_client`, поэтому
13 строк не означают 13 разных CVE.

| Идентификатор в Grype | Алиас CVE | Компонент | Исправленная версия |
|---|---|---|---|
| `GHSA-ppp9-7jff-5vj2` | `CVE-2021-38561` | `golang.org/x/text` | `0.3.7` |
| `GHSA-69ch-w2m2-3vjp` | `CVE-2022-32149` | `golang.org/x/text` | `0.3.8` |
| `GO-2026-5970` | `CVE-2026-56852` | `golang.org/x/text` | `0.39.0` |
| `GO-2026-6629` | `CVE-2026-56851` | `golang.org/x/text` | `0.41.0` |
| `CVE-2026-38753` | — | BusyBox 1.38.0-r9 | Не указана |
| `CVE-2026-38754` | — | BusyBox 1.38.0-r9 | Не указана |
| `CVE-2026-38755` | — | BusyBox 1.38.0-r9 | Не указана |

Для трёх BusyBox CVE Grype использовал `cpe-match`; такие совпадения нужно
проверять по advisory Alpine и версии пакета отдельно. Подробные результаты:
[таблица](reports/static-LkOepYGv/grype-vuln.txt) и
[JSON](reports/static-LkOepYGv/grype-vuln.json). Для safe-образа Grype получил
`0` совпадений: [таблица](reports/static-LkOepYGv/grype-safe.txt) и
[JSON](reports/static-LkOepYGv/grype-safe.json).

Нулевой результат относится к обнаруженным компонентам и использованной базе.
Grype не проверяет ошибки HTTP-логики FileBox и достижимость уязвимых функций
через запросы приложения. Наличие уязвимой версии зависимости само по себе
не подтверждает возможность эксплуатации в этом сервисе.

### Сопоставление с Trivy

Результаты нельзя складывать в одну цифру: Trivy Operator сканировал файловую
систему Job и использовал свою базу и правила сопоставления, а Grype анализировал
Syft SBOM своей базой. В сохранённом повторном отчёте оператора у `vuln`
`HIGH=2` и `UNKNOWN=13`, а у `safe` `HIGH=0` и `UNKNOWN=8`. В более раннем
сохранённом отчёте [`trivy-vuln.yaml`](reports/trivy-vuln.yaml) было
`UNKNOWN=10`. Grype показал 13 High-совпадений у `vuln` и 0 у `safe`. Для сравнения фиксируйте имя компонента,
версию, ID уязвимости, источник данных и дату базы, а не только итоговый счётчик.

## SecObserve: сканирование и импорт одной командой

Скрипт [`scripts/scan_secobserve.py`](scripts/scan_secobserve.py) проверяет локальные
Docker-образы `filebox:vuln` и `filebox:safe`. Для каждого образа он создаёт свежие
Syft JSON и CycloneDX SBOM, затем запускает Grype и сохраняет результаты в родном
JSON и CycloneDX JSON. Затем Trivy через Docker сканирует те же ID образов и
сохраняет CycloneDX с уязвимостями. Сохранённые Falco-события преобразуются в
SARIF. При `--upload` скрипт отправляет компоненты, CVE и runtime-события
в SecObserve через API.

Нужны Python 3, Docker с доступом из WSL, Syft и Grype в `PATH`, а также уже
собранные образы. Дополнительные Python-пакеты не требуются. Сборку образов,
установку инструментов и запуск SecObserve скрипт не выполняет.
Trivy CLI в WSL не нужен: используется `mirror.gcr.io/aquasec/trivy:0.77.0`,
Docker socket и кеш `filebox-trivy-cache`. Первый запуск скачивает образ и базу;
образ можно заменить через `--trivy-image`.

### Подготовка SecObserve

В веб-интерфейсе нужны продукты `FileBox-vuln`, `FileBox-safe` и
`FileBox-runtime`. Первые два содержат SBOM и результаты Grype/Trivy,
последний — события Falco. На странице своего пользователя создайте **User API token**.
Пользователь должен иметь права импорта во все три продукта — роль `Upload` или выше.
Один Product API token ограничен одним продуктом и для общей загрузки не подходит.

Адрес backend по умолчанию — `http://secobserve-backend.localhost/api`.
Это отдельный адрес от веб-интерфейса `http://secobserve.localhost`.
Для другого адреса используйте `--api-url` или переменную `SO_API_BASE_URL`;
допустим адрес backend как с `/api`, так и без него.

### Запуск в WSL

Создать отчёты и сразу загрузить их в SecObserve:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 scripts/scan_secobserve.py --upload
```

По умолчанию скрипт берёт последний по времени изменения файл
`reports/falco-*/falco-alerts.jsonl` и печатает его путь. Это уже записанные
события: скрипт не читает Kubernetes-логи и не вызывает алерты. Для конкретной
записи укажите путь явно:

```bash
python3 scripts/scan_secobserve.py --upload \
  --falco-report reports/falco-1nAgR5at/falco-alerts.jsonl
```

Для видео используйте JSONL текущей записи из раздела Falco. Если файл не найден,
скрипт явно сообщает, что Falco пропущен; пустой или повреждённый JSONL останавливает
запуск. `--skip-falco` и `--skip-trivy` исключают соответствующий инструмент
из нового запуска. `--falco-product ИМЯ` меняет продукт для runtime-событий.

Скрипт скрыто запросит API-токен. Токен не записывается в файлы и не передаётся
в аргументах команд. Чтобы не вводить его при каждом запуске в этом терминале:

```bash
read -rsp 'SecObserve User API token: ' SO_API_TOKEN
printf '\n'
export SO_API_TOKEN
python3 scripts/scan_secobserve.py --upload
```

Для завершения этой сессии с токеном используйте `unset SO_API_TOKEN`.
Для создания отчётов без отправки в SecObserve:

```bash
python3 scripts/scan_secobserve.py
```

После локального запуска скрипт напечатает готовую команду `--upload-only`
с путём к отчётам. Она также подходит для повторной отправки после ошибки API,
без повторного сканирования. Для этого режима нужны сохранённые CycloneDX-файлы
обоих образов, SARIF событий выбранного запуска и маркер `scan-complete.json`.
Старые завершённые каталоги только с Syft/Grype также поддерживаются: новые
отчёты при `--upload-only` не создаются. Параметры `--skip-*` и `--falco-report`
применяются только к новому запуску.

### Как импортируются Trivy и Falco

Trivy загружает **свежий скан локальных Docker-образов**. Сохранённые YAML
`VulnerabilityReport` от Trivy Operator скрипт не конвертирует. Поэтому эти
находки могут отличаться от rootfs-отчётов оператора. Grype и Trivy используют
штатный [CycloneDX-импорт SecObserve](https://secobserve.github.io/SecObserve/integrations/supported_scanners/).

Для Falco используется наш адаптер JSONL → SARIF: штатного Falco-парсера
в списке SecObserve нет. В интерфейсе события отображаются через парсер `SARIF`
со scanner `Falco runtime adapter` в продукте `FileBox-runtime`, сервисе `falco`.
Описание и evidence содержат исходный JSON, время, правило, priority, команду,
Pod и namespace. Это runtime-наблюдения; адаптер не присваивает им CVE/CVSS.

Приоритеты преобразуются для сортировки в SecObserve:

| Falco priority | SARIF level | Severity SecObserve |
| --- | --- | --- |
| Emergency, Alert, Critical, Error | error | High |
| Warning | warning | Medium |
| Notice, Informational, Debug | note | Low |

Это политика адаптера; исходный priority сохраняется. В частности,
`Terminal shell in container` с priority `Notice` будет иметь severity `Low`.
SARIF-парсер SecObserve относится к SAST: метка типа определяется форматом импорта,
а событие в описании явно обозначено как runtime.

Каждое уникальное Falco-событие получает отдельный файл
`falco-events/falco-<SHA256 события>.sarif` и название с временем и ID события.
При повторной отправке того же JSON сохраняются имя файла и идентичность
наблюдения. Новый JSONL не закрывает предыдущие события: отсутствие события
в следующем отрывке логов не означает устранения. Разбирать и закрывать такие
наблюдения нужно после анализа вручную. Этот способ рассчитан на учебные записи,
а не на непрерывную передачу большого потока логов.

### Результаты и повторные запуски

Каждый запуск создаёт отдельный каталог отчётов с временной меткой.
В нём находятся SBOM, отчёты Grype и Trivy, ID образов, версии инструментов,
сведения о базе Grype, копия `falco-source.jsonl` и SARIF в `falco-events/`.
При загрузке сохраняются также ответы API `import-*.json` со
счётчиками созданных, обновлённых и закрытых находок либо компонентов.
Новые каталоги исключены из Git; эталонные отчёты в `reports/static-LkOepYGv`
сохраняются отдельно.

В SecObserve откройте `FileBox-vuln` и `FileBox-safe`: состав образов доступен
в компонентах, результаты Grype и Trivy — в observations. Falco смотрите отдельно
в `FileBox-runtime`. Количество находок зависит от образов и актуальных баз;
совпадения не равны количеству уникальных CVE. Одна CVE может присутствовать
у обоих сканеров; их счётчики нельзя просто складывать. В настройках SecObserve
доступна [cross-scanner deduplication](https://secobserve.github.io/SecObserve/usage/import_observations/#cross-scanner-deduplication);
скрипт её не меняет.

Имена загружаемых файлов постоянны: `grype-vuln.cdx.json` и
`grype-safe.cdx.json`, `trivy-vuln.cdx.json`, `trivy-safe.cdx.json`.
Для образов ветка и сервис не задаются. При повторном импорте в тот же
продукт и ту же проверку SecObserve обновляет существующие observations и
помечает исчезнувшие как `Resolved`. Старые ручные импорты с другим именем файла,
веткой или сервисом считаются отдельными проверками.

Перед отправкой должны успешно завершиться все выбранные сканирования и конвертация
Falco. При ошибке скрипт
останавливается с ненулевым кодом; незавершённый запуск не импортируется.
Загрузка продуктов состоит из отдельных запросов: если API вернул ошибку
посередине, предыдущие успешные импорты уже сохранены. Исправьте причину и
повторите `--upload-only` для этого каталога.

Справка: [API-токены](https://secobserve.github.io/SecObserve/integrations/rest_api/),
[импорт уязвимостей](https://secobserve.github.io/SecObserve/usage/import_observations/),
[загрузка SBOM](https://secobserve.github.io/SecObserve/usage/upload_sbom/).

## Проверка safe-версии

```bash
cd demo-safe
go test ./...
go vet ./...
```

## Автоматические тесты

Запустите `./tests/run.sh` из корня репозитория. Набор проверяет HTTP API обеих версий и защиту путей в `demo-safe`. [Запуск и покрытие тестов](tests/README.md)

## Следующие этапы

Обязательная структура Report/Demo I–VII и материалы для каждого раздела
собраны в [REPORT.md](REPORT.md).

Trivy-отчёты обеих версий сохранены в [safe](reports/trivy-safe.yaml) и
[vuln](reports/trivy-vuln.yaml). Falco установлен, контролируемое runtime-событие
получено и сохранено в [JSONL](reports/falco-1nAgR5at/falco-alerts.jsonl).
Kubescape, Syft и Grype также выполнены; их отчёты находятся в
[reports/static-LkOepYGv](reports/static-LkOepYGv).

1. Выполнить импорт в SecObserve скриптом `scripts/scan_secobserve.py --upload`
   и проверить результаты в интерфейсе.
2. Оформить сравнение результатов уязвимой и безопасной версий и анализ
   зафиксированного runtime-события.
