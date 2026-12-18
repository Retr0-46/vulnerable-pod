# FileBox automated tests

The tests check the shared HTTP API of `demo-safe` and `demo-vuln`. They also check path and input handling in `demo-safe`.

## Run the full suite

You need Docker with Compose. Run this command in the repository root:

```sh
./tests/run.sh
```

The script first runs the Go test in a container with no network. Then it builds both app versions from the current source. It runs the HTTP tests in the inner Docker network with no open host ports. On exit, the script removes the containers, network, temporary volumes and app images built for the run.

When the run passes, Go prints `PASS` for `TestSafePathContainment` and its three subtests. `unittest` prints `Ran 10 tests` and `OK`. If a check fails, the script exits with a non-zero code.

## HTTP checks

| Versions | What is checked |
| --- | --- |
| `demo-safe`, `demo-vuln` | `/healthz`, `/version`, file upload, file list in `/files`, same downloaded content, `404` for a missing file and normal ZIP extract |
| `demo-safe` | `405` and `Allow` header for unsupported methods, `400` for a missing `file` field, a bad name or a bad ZIP, `413` for a file over 50 MiB, and `409` for a second extract into the same folder |
| `demo-safe` | Full file download for one `Range` request, and `Content-Disposition` and `X-Content-Type-Options` headers |

The Python tests use only the standard library. [HTTP test code](test_filebox.py)

The HTTP tests need the Compose network. They run only when `FILEBOX_HTTP_TESTS=1`. `./tests/run.sh` sets this value for you. A plain `unittest discover` skips these tests, so the command does not fail when the services are not running.

## Path traversal checks

`TestSafePathContainment` calls the path check functions in `demo-safe` directly. Each subtest checks a good input and a path to a neighbor folder.

| Function | What is checked |
| --- | --- |
| `safeFileName` | File name check for upload and download |
| `safeChildPath` | Check that the final path stays in the storage folder |
| `safeArchivePath` | ZIP output path check with normal nested folders |

The Go test uses a temp folder. [Path check code](path_containment_test.go)

## SecObserve import tests

Run the separate import script tests from the repository root:

```bash
python3 tests/test_scan_secobserve.py -v
```

You only need Python 3. The tests start a temp HTTP server on loopback. They check multipart upload of SBOM, Grype, Trivy, Kubescape and Falco data to separate products. They also check auth, stable file names, the saved Falco JSON and priorities, event IDs, and the merge of exact repeats in one JSONL. Other checks cover equal image IDs for Syft and Trivy, an empty CVE list, stops on HTTP errors, redirects, an incomplete scan, a missing manifest file, a broken report and a scanner error. The tests do not use a real SecObserve or Docker. You should see `Ran 17 tests` and `OK`. [Test code](test_scan_secobserve.py)
