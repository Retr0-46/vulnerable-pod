# FileBox: команды для видеодемонстрации

Сценарий на 7–10 минут для текущего этапа: FileBox в kind, Trivy Operator,
проверка образов и конфигурации. Все команды выполняются в **Ubuntu/WSL2**.
Основной сценарий начинается с уже работающего кластера `security-lab`.
Дополнительные блоки в конце: повторное сканирование и подготовка с нуля.

Команды с HTTP обращаются только к локальным портам. Основные действия выполняйте
в терминале 1; терминалы 2 и 3 оставьте для `port-forward`.

## 0. Подготовка до записи — терминал 1

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project

docker version --format '{{.Server.Version}}'
kind get clusters
kubectl --context kind-security-lab get nodes
helm --kube-context kind-security-lab -n trivy-system list
docker image inspect filebox:vuln filebox:safe --format '{{.RepoTags}} {{.Id}}'

mkdir -p reports
demo_dir=$(mktemp -d "$PWD/reports/video-XXXXXXXX")
printf 'FileBox video demo\n' > "$demo_dir/hello.txt"
printf 'Файлы этой демонстрации: %s\n' "$demo_dir"
```

Должны существовать кластер `security-lab`, оба образа FileBox и Helm-релиз
`trivy-operator` со статусом `deployed`. Переменная `demo_dir` нужна в следующих
блоках: продолжайте выполнять их в этом же терминале.

Определите функцию для запуска Trivy через Docker. Она действует только в текущем
терминале и не требует установки Trivy CLI в Ubuntu.

```bash
trivy_demo() {
  docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v filebox-trivy-cache:/root/.cache/ \
    -v "$PWD:/workspace:ro" \
    -w /workspace \
    -e TRIVY_DB_REPOSITORY=mirror.gcr.io/aquasec/trivy-db \
    mirror.gcr.io/aquasec/trivy:0.77.0 "$@"
}

trivy_demo --version
trivy_demo image --download-db-only --no-progress
trivy_demo config --quiet ./k8s > "$demo_dir/k8s-preview.txt"
```

Дождитесь завершения: заранее загрузятся база CVE и правила проверки
конфигурации. Следующие сканирования используют тот же кеш, но при необходимости
могут обновить его. После подготовки можно очистить экран командой `clear`.

## 1. Подключение к приложению — терминалы 2 и 3

В терминале 2:

```bash
kubectl --context kind-security-lab -n security-lab \
  port-forward --address 127.0.0.1 service/demo-vuln 8081:8080
```

В терминале 3:

```bash
kubectl --context kind-security-lab -n security-lab \
  port-forward --address 127.0.0.1 service/demo-safe 8082:8080
```

Ожидается `Forwarding from 127.0.0.1:8081 -> 8080` и аналогичная строка для 8082.
Оставьте команды работающими. Если эти подключения уже открыты, используйте их;
повторный запуск на занятом порту выдаст `address already in use`.

В браузере можно открыть `http://127.0.0.1:8081/` и `http://127.0.0.1:8082/`.

## 2. Начало записи: архитектура и состояние — терминал 1

Что сказать: «В Kubernetes работают две версии одного файлового сервиса.
Уязвимая содержит устаревшую зависимость, исправленная — проверки входных данных
и минимальный контейнерный образ».

```bash
kubectl --context kind-security-lab -n security-lab get deployments,pods,services

cat demo-vuln/go.mod
cat demo-safe/go.mod
cat demo-vuln/Dockerfile
cat demo-safe/Dockerfile
```

Показать: оба Deployment готовы (`1/1`); в vuln есть `golang.org/x/text v0.3.5`.
Финальный образ vuln основан на Alpine, safe — на `scratch`. Обе версии
собираются многоэтапной сборкой, обе имеют стандартную библиотеку Go в бинарнике.

## 3. Работа файлового сервиса — терминал 1

Что сказать: «У обеих версий одинаковый основной API: загрузка, список файлов,
скачивание и распаковка ZIP. Проверю обычную работу с файлом».

```bash
curl -fsS --max-time 10 http://127.0.0.1:8081/version
curl -fsS --max-time 10 http://127.0.0.1:8082/version

curl -fsS --max-time 10 \
  -F "file=@$demo_dir/hello.txt" -F 'name=hello-video.txt' \
  http://127.0.0.1:8081/upload

curl -fsS --max-time 10 \
  -F "file=@$demo_dir/hello.txt" -F 'name=hello-video.txt' \
  http://127.0.0.1:8082/upload

curl -fsS --max-time 10 http://127.0.0.1:8082/files
curl -fsS --max-time 10 'http://127.0.0.1:8081/download?file=hello-video.txt'
curl -fsS --max-time 10 'http://127.0.0.1:8082/download?file=hello-video.txt' \
  -o "$demo_dir/downloaded.txt"
cmp "$demo_dir/hello.txt" "$demo_dir/downloaded.txt" && printf 'Содержимое совпадает\n'
```

Ожидается: `filebox 0.1.0` и `filebox 0.1.0-safe`, успешное сохранение файла,
`hello-video.txt` в списке и сообщение `Содержимое совпадает`.
Повторная загрузка под тем же именем заменяет этот демонстрационный файл.

Показать распаковку обычного ZIP в safe-версии:

```bash
python3 - "$demo_dir/notes.zip" <<'PY'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "w") as archive:
    archive.writestr("notes.txt", "FileBox archive demo\n")
PY

curl -fsS --max-time 10 \
  -F "archive=@$demo_dir/notes.zip;filename=notes-$(basename "$demo_dir").zip" \
  http://127.0.0.1:8082/unzip
```

Ожидается `extracted 1 entries into ...`. Имя архива включает уникальное имя
папки записи. Повторная распаковка того же архива в той же сессии вернёт HTTP
`409`: safe-версия предотвращает замену уже существующего каталога распаковки.

Показать проверку имени в safe-версии:

```bash
curl -sS --max-time 10 -w '\nHTTP %{http_code}\n' \
  -F "file=@$demo_dir/hello.txt" -F 'name=report:final.txt' \
  http://127.0.0.1:8082/upload
```

Ожидается `invalid file name` и HTTP `400`: safe-версия отклоняет недопустимое имя.
Эта проверка показывает поведение приложения. Trivy отдельно проверяет известные
CVE компонентов и конфигурацию; он не подтверждает исправление всех ошибок кода.

## 4. Автоматические отчёты Trivy Operator — терминал 1

Что сказать: «Operator наблюдает за ресурсами Kubernetes, запускает задания
сканирования и сохраняет отчёты как объекты Kubernetes».

```bash
cat helm/trivy-values.yaml

kubectl --context kind-security-lab -n trivy-system get deployments,pods,jobs

kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
  -o 'custom-columns=IMAGE:.report.artifact.tag,CRITICAL:.report.summary.criticalCount,HIGH:.report.summary.highCount,UNKNOWN:.report.summary.unknownCount,UPDATED:.report.updateTimestamp'

kubectl --context kind-security-lab -n security-lab get configauditreports \
  -o 'custom-columns=NAME:.metadata.name,HIGH:.report.summary.highCount,MEDIUM:.report.summary.mediumCount,LOW:.report.summary.lowCount'
```

### Получить полные отчёты и открыть их на видео

Таблица выше — только сводка. Полный отчёт содержит `report.summary` и
`report.vulnerabilities`: компонент (`resource`), идентификатор CVE
(`vulnerabilityID`), серьёзность (`severity`), установленную версию
(`installedVersion`) и версию с исправлением конкретной CVE (`fixedVersion`).

Сначала посмотрите актуальные имена отчётов:

```bash
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports
```

Сохраните отдельные YAML для safe и vuln. Имена ниже соответствуют текущим
ReplicaSet. После нового развёртывания хеш в имени может измениться — тогда
подставьте имена из предыдущей команды.

```bash
mkdir -p reports

kubectl --context kind-security-lab -n security-lab \
  get vulnerabilityreports replicaset-demo-safe-858f9db8b9-filebox \
  -o yaml > reports/trivy-safe.yaml

kubectl --context kind-security-lab -n security-lab \
  get vulnerabilityreports replicaset-demo-vuln-89ff797c7-filebox \
  -o yaml > reports/trivy-vuln.yaml

# Оба полных отчёта одним файлом; имена ReplicaSet указывать не нужно.
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
  -o yaml > reports/trivy-all.yaml

explorer.exe "$(wslpath -w "$PWD/reports")"
```

В Проводнике откроется `C:\Users\Retr046\Desktop\NCS\project\reports`.
Откройте `trivy-vuln.yaml` в редакторе и покажите запись `golang.org/x/text`:
`installedVersion: v0.3.5`, CVE и `fixedVersion`. Затем откройте
`trivy-safe.yaml` и сравните состав находок.

Для просмотра прямо в терминале:

```bash
less reports/trivy-vuln.yaml
```

В `less` введите `/golang.org/x/text` и нажмите Enter, чтобы найти зависимость;
`n` — следующее совпадение, `q` — выход. Чтобы получить JSON, используйте
`-o json` и расширение `.json`.

Эти команды сохраняют отчёты в корне папки `reports` и при повторном запуске
перезаписывают одноимённые файлы. Шаг 7 дополнительно сохраняет общий снимок
отчётов и метаданные в отдельную папку текущей записи `$demo_dir`.

Снимок при подготовке 12 декабря 2026 года:

| Образ | CRITICAL в Operator | HIGH в Operator | UNKNOWN в Operator |
|---|---:|---:|---:|
| safe | 0 | 0 | 8 |
| vuln | 0 | 2 | 10 |

Объяснить:

- `targetNamespaces: security-lab` задаёт область наблюдения;
- `rootfs` позволяет находить зависимости в собранном Go-бинарнике;
- `runAsUser: 0` в Helm values относится к сканирующим контейнерам;
- завершённые задания сканирования удаляются, отчёты остаются;
- в этом режиме в сканирование попадает также бинарник самого Trivy. В README
  восемь общих UNKNOWN связаны с его зависимостями; ниже проверим образы напрямую.

Числа — ориентир для текущего состояния базы и версий инструментов. На видео
комментируйте фактический вывод. UNKNOWN требует анализа и не означает низкий риск.

## 5. Прямое сравнение образов и проверка для CI — терминал 1

Что сказать: «Теперь проверю непосредственно локальные Docker-образы.
Проверка вернёт код 1 при обнаружении HIGH или CRITICAL. Такой код можно
использовать, чтобы остановить сборку в CI».

```bash
vuln_exit=0
trivy_demo image --quiet --image-src docker --scanners vuln \
  --severity HIGH,CRITICAL --exit-code 1 filebox:vuln || vuln_exit=$?
printf 'Код проверки vuln: %s\n' "$vuln_exit"
```

Ожидается код `1` и таблица CVE для `golang.org/x/text v0.3.5`.
В проверенном запуске CLI нашёл **4 HIGH**: `CVE-2021-38561`, `CVE-2022-32149`,
`CVE-2026-56851`, `CVE-2026-56852`. В текущем отчёте Operator две последние
записи имеют серьёзность UNKNOWN. Сопоставляйте также идентификаторы CVE,
компоненты, версии и время проверки.

```bash
safe_exit=0
trivy_demo image --quiet --image-src docker --scanners vuln \
  --severity HIGH,CRITICAL --exit-code 1 filebox:safe || safe_exit=$?
printf 'Код проверки safe: %s\n' "$safe_exit"
```

Ожидается код `0` и отсутствие HIGH/CRITICAL. В safe-версии зависимость `x/text`
удалена. Код `1` сам по себе также может означать ошибку запуска сканера:
проверяйте таблицу находок и сообщения об ошибках.

Чтобы показать полную проверку safe-образа, включая UNKNOWN и остальные уровни:

```bash
trivy_demo image --quiet --image-src docker --scanners vuln filebox:safe
```

На момент подготовки для `app/filebox` получено `0` известных уязвимостей.
Это результат проверки компонентов по базе CVE, а не гарантия безопасности
всего приложения. Здесь сравниваются две заранее собранные версии. Фактическую
замену работающего образа на видео этот блок не выполняет.

## 6. Проверка конфигурации Kubernetes — терминал 1

```bash
kubectl --context kind-security-lab -n security-lab get deployments \
  -o 'custom-columns=NAME:.metadata.name,UID:.spec.template.spec.securityContext.runAsUser,READONLY_ROOT:.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem,PRIVILEGE_ESCALATION:.spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation'

trivy_demo config --quiet ./k8s
```

Ожидается UID `65532`, `READONLY_ROOT=true` и `PRIVILEGE_ESCALATION=false` у обеих
версий. В манифестах также сброшены capabilities и включён `RuntimeDefault` seccomp.

В текущей конфигурации Trivy выдаёт **4 LOW на каждый Deployment**: отсутствуют
CPU/memory `requests` и `limits`. Это оставшиеся замечания к ресурсам Kubernetes;
отсутствие CVE в safe-образе не устраняет их автоматически.

## 7. Сохранение результатов и завершение — терминал 1

```bash
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
  -o yaml > "$demo_dir/operator-vulnerabilityreports.yaml"
kubectl --context kind-security-lab -n security-lab get configauditreports \
  -o yaml > "$demo_dir/operator-configauditreports.yaml"

trivy_demo image --quiet --image-src docker --scanners vuln --format json \
  filebox:vuln > "$demo_dir/trivy-vuln.json"
trivy_demo image --quiet --image-src docker --scanners vuln --format json \
  filebox:safe > "$demo_dir/trivy-safe.json"
trivy_demo config --quiet --format json ./k8s > "$demo_dir/trivy-k8s.json"

docker image inspect filebox:vuln filebox:safe \
  --format '{{.RepoTags}} {{.Id}}' > "$demo_dir/images.txt"
trivy_demo --version > "$demo_dir/trivy-version.txt"
date -Iseconds > "$demo_dir/recorded-at.txt"

ls -lh "$demo_dir"
```

Что сказать: «Сравнение показало известные CVE устаревшей зависимости в vuln.
В safe эта зависимость удалена, а прямая проверка образа не обнаружила известных
CVE. Отдельно сохранены замечания к конфигурации и результаты работы приложения».

Текущий сценарий покрывает реализованные части проекта. Falco, SecObserve,
Kubescape, Syft и Grype перечислены в README как следующие этапы. Для них нужен
отдельный сценарий после установки и проверки. Trivy выполняет статические
проверки; наблюдение за событиями процессов во время выполнения — задача Falco.

После записи остановите оба `port-forward` через `Ctrl+C` в терминалах 2 и 3.
Рабочие Pod и сохранённые отчёты продолжат существовать. Папка текущей записи
находится по пути, напечатанному в переменной `demo_dir`.

## Дополнительно: показать создание scan Job вживую

Вставьте этот блок после шага 4, если хотите показать повторное сканирование.
Сначала сохраните текущие отчёты в терминале 1:

```bash
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports \
  -o yaml > "$demo_dir/operator-before-rescan.yaml"
```

В отдельном терминале 4 начните наблюдение **до** запуска повторной проверки:

```bash
kubectl --context kind-security-lab -n trivy-system get pods --watch
```

В терминале 1 удалите только отчёты ReplicaSet контейнера `filebox` в лаборатории.
Operator должен создать их заново; приложение и Helm-релиз продолжают работать.

```bash
kubectl --context kind-security-lab -n security-lab delete vulnerabilityreports \
  -l 'trivy-operator.container.name=filebox,trivy-operator.resource.kind=ReplicaSet'

kubectl --context kind-security-lab -n security-lab get vulnerabilityreports --watch
```

В терминале 4 будут видны scan Pod: инициализация, работа и последующее удаление.
В терминале 1 дождитесь двух новых отчётов и нажмите `Ctrl+C` в обоих наблюдениях.
Первое сканирование может занять несколько минут, в том числе на загрузку базы.
Затем повторите команду со столбцами `HIGH`, `UNKNOWN`, `UPDATED` из шага 4.

## Дополнительно: подготовка кластера и образов с нуля

Этот блок нужен, если окружение ещё не развёрнуто. В текущем работающем
окружении начинайте с шага 0. Предварительно нужны Docker Desktop с WSL
Integration, `kind`, `kubectl` и Helm.

Только если `kind get clusters` не показывает `security-lab`:

```bash
kind create cluster --name security-lab
```

Сборка и развёртывание:

```bash
cd /mnt/c/Users/Retr046/Desktop/NCS/project
docker build -t filebox:vuln ./demo-vuln
docker build -t filebox:safe ./demo-safe
kind load docker-image filebox:vuln filebox:safe --name security-lab

kubectl --context kind-security-lab apply -f k8s/namespace.yaml
kubectl --context kind-security-lab apply -f k8s/
kubectl --context kind-security-lab -n security-lab rollout status deployment/demo-vuln --timeout=120s
kubectl --context kind-security-lab -n security-lab rollout status deployment/demo-safe --timeout=120s

helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update aqua
helm --kube-context kind-security-lab upgrade --install trivy-operator aqua/trivy-operator \
  --version 0.39.0 --namespace trivy-system --create-namespace \
  -f helm/trivy-values.yaml
kubectl --context kind-security-lab -n trivy-system \
  rollout status deployment/trivy-operator --timeout=180s
```

Если заново собрали образы с теми же тегами для существующих Deployment,
после `kind load docker-image` выполните перезапуск обоих Deployment и дождитесь
готовности. Данные в `emptyDir` теряются при замене Pod.

```bash
kubectl --context kind-security-lab -n security-lab \
  rollout restart deployment/demo-vuln deployment/demo-safe
kubectl --context kind-security-lab -n security-lab rollout status deployment/demo-vuln --timeout=120s
kubectl --context kind-security-lab -n security-lab rollout status deployment/demo-safe --timeout=120s
```

## Если что-то не получилось во время подготовки

- `trivy_demo: command not found`: заново определите функцию из шага 0 в этом
  терминале. Сам Operator не устанавливает CLI в WSL.
- `connection refused` от `curl`: проверьте, что работают оба `port-forward`
  и оба Deployment готовы.
- `ErrImageNeverPull`: выполните `kind load docker-image` из блока подготовки.
- Scan Pod в `Init`: дождитесь загрузки базы; текущее состояние можно посмотреть
  командами ниже. После успешной проверки scan Pod может уже отсутствовать.

```bash
kubectl --context kind-security-lab -n trivy-system get pods,jobs
kubectl --context kind-security-lab -n trivy-system get events --sort-by=.lastTimestamp
kubectl --context kind-security-lab -n trivy-system logs deployment/trivy-operator --tail=50
kubectl --context kind-security-lab -n security-lab get vulnerabilityreports
```

Справка: [форматы отчётов Trivy](https://trivy.dev/docs/latest/configuration/reporting/),
[коды завершения](https://trivy.dev/docs/latest/configuration/others/#exit-code),
[работа Trivy Operator](https://github.com/aquasecurity/trivy-operator#introduction).
