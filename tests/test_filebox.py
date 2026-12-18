import http.client
import io
import json
import os
import time
import unittest
import uuid
import zipfile
from contextlib import closing
from urllib.parse import urlencode


VARIANTS = ("safe", "vuln")
MIB = 1024 * 1024


def request(variant, path, *, method="GET", body=None, headers=None):
    with closing(http.client.HTTPConnection(f"demo-{variant}", 8080, timeout=10)) as client:
        client.request(method, path, body=body, headers=headers or {})
        response = client.getresponse()
        return response.status, response.headers, response.read()


def post_file(variant, path, field, filename, content, *, save_as=None):
    boundary = uuid.uuid4().hex
    prefix = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    suffix = b"\r\n"
    if save_as is not None:
        suffix += (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="name"\r\n\r\n'
            f"{save_as}\r\n"
        ).encode()
    suffix += f"--{boundary}--\r\n".encode()
    return request(
        variant,
        path,
        method="POST",
        body=(prefix, content, suffix),
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(prefix) + len(content) + len(suffix)),
        },
    )


def archive_bytes():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("summary.txt", "FileBox test archive\n")
        archive.writestr("notes/details.txt", "Ordinary nested entry\n")
    return output.getvalue()


def download_path(name):
    return "/download?" + urlencode({"file": name})


@unittest.skipUnless(os.environ.get("FILEBOX_HTTP_TESTS") == "1",
                     "HTTP tests need the compose network; use tests/run.sh")
class FileBoxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for variant in VARIANTS:
            deadline = time.monotonic() + 30
            while True:
                try:
                    status, _, _ = request(variant, "/healthz")
                    if status == 200:
                        break
                    last_error = f"HTTP {status}"
                except (OSError, http.client.HTTPException) as error:
                    last_error = str(error)
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"demo-{variant} did not become ready: {last_error}")
                time.sleep(0.25)

    def expect_status(self, response, expected):
        status, headers, body = response
        self.assertEqual(status, expected, body[:200])
        return headers, body

    def test_health_and_version(self):
        for variant in VARIANTS:
            with self.subTest(variant=variant):
                headers, health = self.expect_status(request(variant, "/healthz"), 200)
                self.assertEqual(health, b"ok\n")
                if variant == "safe":
                    self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
                _, version = self.expect_status(request(variant, "/version"), 200)
                suffix = "-safe" if variant == "safe" else ""
                self.assertRegex(version.decode().strip(), rf"^filebox \d+\.\d+\.\d+{suffix}$")

    def test_upload_list_and_download(self):
        content = b"0123456789abcdef" * (2 * MIB // 16)
        for variant in VARIANTS:
            with self.subTest(variant=variant):
                filename = f"roundtrip-{uuid.uuid4().hex}.bin"
                self.expect_status(
                    post_file(variant, "/upload", "file", "original.bin", content, save_as=filename),
                    200,
                )
                _, listing = self.expect_status(request(variant, "/files"), 200)
                self.assertIn(filename, json.loads(listing)["files"])
                _, downloaded = self.expect_status(request(variant, download_path(filename)), 200)
                self.assertEqual(downloaded, content)

    def test_missing_file(self):
        for variant in VARIANTS:
            with self.subTest(variant=variant):
                name = f"missing-{uuid.uuid4().hex}.txt"
                self.expect_status(request(variant, download_path(name)), 404)

    def test_regular_zip(self):
        for variant in VARIANTS:
            with self.subTest(variant=variant):
                name = f"archive-{uuid.uuid4().hex}.zip"
                _, body = self.expect_status(
                    post_file(variant, "/unzip", "archive", name, archive_bytes()),
                    200,
                )
                self.assertIn(b"extracted 2", body)

    def test_safe_enforces_http_methods(self):
        for path, invalid_method, allowed_method in (
            ("/healthz", "POST", "GET"),
            ("/version", "POST", "GET"),
            ("/files", "POST", "GET"),
            ("/download", "POST", "GET"),
            ("/upload", "GET", "POST"),
            ("/unzip", "GET", "POST"),
        ):
            with self.subTest(path=path):
                response = request("safe", path, method=invalid_method)
                headers, _ = self.expect_status(response, 405)
                self.assertEqual(headers.get("Allow"), allowed_method)

    def test_safe_rejects_invalid_uploads(self):
        for field, save_as in (("other", None), ("file", "report:final.txt")):
            with self.subTest(field=field, save_as=save_as):
                self.expect_status(
                    post_file("safe", "/upload", field, "report.txt", b"test", save_as=save_as),
                    400,
                )

    def test_safe_rejects_file_over_limit(self):
        filename = f"large-{uuid.uuid4().hex}.txt"
        self.expect_status(
            post_file("safe", "/upload", "file", filename, b"a" * (50 * MIB + 1)),
            413,
        )
        self.expect_status(request("safe", download_path(filename)), 404)

    def test_safe_rejects_non_zip(self):
        self.expect_status(
            post_file("safe", "/unzip", "archive", "invalid.zip", b"plain text\n"),
            400,
        )

    def test_safe_rejects_duplicate_zip_destination(self):
        name = f"duplicate-{uuid.uuid4().hex}.zip"
        content = archive_bytes()
        self.expect_status(post_file("safe", "/unzip", "archive", name, content), 200)
        self.expect_status(post_file("safe", "/unzip", "archive", name, content), 409)

    def test_safe_download_ignores_single_range(self):
        filename = f"download-{uuid.uuid4().hex}.txt"
        content = b"FileBox sample text\n"
        self.expect_status(post_file("safe", "/upload", "file", filename, content), 200)
        headers, body = self.expect_status(
            request("safe", download_path(filename), headers={"Range": "bytes=0-3"}),
            200,
        )
        self.assertEqual(body, content)
        self.assertIsNone(headers.get("Content-Range"))
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("attachment", headers.get("Content-Disposition", ""))
