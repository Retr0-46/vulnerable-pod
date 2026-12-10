package main

import (
	"archive/zip"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/text/language"
)

const (
	listenAddr = ":8080"
	uploadDir  = "./data/uploads"
)

func main() {
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", uploadDir, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", indexHandler)
	mux.HandleFunc("/upload", uploadHandler)
	mux.HandleFunc("/download", downloadHandler)
	mux.HandleFunc("/files", listHandler)
	mux.HandleFunc("/unzip", unzipHandler)
	mux.HandleFunc("/version", versionHandler)
	mux.HandleFunc("/healthz", healthHandler)

	log.Printf("FileBox listening on %s (upload dir: %s)", listenAddr, uploadDir)
	// VULN: no timeouts at all -> Slowloris-style DoS (gosec G114)
	log.Fatal(http.ListenAndServe(listenAddr, mux))
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func versionHandler(w http.ResponseWriter, r *http.Request) {
	// Touch x/text so the pinned old version is linked into the binary
	// and shows up in Syft/Grype/Trivy scans.
	_, _ = language.Parse("en")
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "filebox 0.1.0\n")
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<!doctype html>
<html><body>
<h1>FileBox</h1>
<p>Intentionally vulnerable file upload/download service.</p>

<h2>Upload</h2>
<form action="/upload" method="post" enctype="multipart/form-data">
  <input type="file" name="file"><br>
  <label>save as (optional): <input type="text" name="name" size="40"></label><br>
  <button type="submit">Upload</button>
</form>

<h2>Unzip</h2>
<form action="/unzip" method="post" enctype="multipart/form-data">
  <input type="file" name="archive" accept=".zip"><br>
  <button type="submit">Extract</button>
</form>

<h2>Browse</h2>
<ul>
  <li><a href="/files">/files</a> &mdash; JSON listing of the upload dir</li>
  <li><a href="/download?file=example.txt">/download?file=example.txt</a></li>
</ul>
</body></html>
`)
}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	// VULN: no http.MaxBytesReader, no request-size limit -> disk/memory DoS.
	// (ParseMultipartForm's maxMemory only covers RAM; the rest spills to /tmp.)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	file, hdr, err := r.FormFile("file")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer file.Close()

	// VULN: `name` is a plain form field, fully attacker-controlled.
	// filepath.Join("data/uploads", "../../evil.txt") == "evil.txt"
	// -> arbitrary file write, outside the upload dir.
	name := r.FormValue("name")
	if name == "" {
		// hdr.Filename has already been filepath.Base()'d by Go's multipart
		// parser, so this fallback alone is *less* dangerous.
		name = hdr.Filename
	}

	dst := filepath.Join(uploadDir, name)

	// VULN: no check that dst is still inside uploadDir
	// (missing filepath.Rel / os.Root containment check).
	out, err := os.Create(dst) // gosec G304: file path from variable
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer out.Close()

	if _, err := io.Copy(out, file); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "saved to %s\n", dst)
}

func downloadHandler(w http.ResponseWriter, r *http.Request) {
	// VULN: `file` is taken from the query string and joined onto uploadDir.
	// filepath.Join does NOT prevent `..`:
	//   /download?file=../../../../etc/passwd
	name := r.URL.Query().Get("file")
	if name == "" {
		http.Error(w, "missing ?file=", http.StatusBadRequest)
		return
	}
	path := filepath.Join(uploadDir, name)

	// VULN: http.ServeFile protects against `..` in *r.URL.Path*, but not
	// in query values. It also parses the Range header without limiting
	// the number of ranges -> Range-based CPU DoS.
	http.ServeFile(w, r, path)
}

func listHandler(w http.ResponseWriter, r *http.Request) {
	// VULN: directory listing / information disclosure
	entries, err := os.ReadDir(uploadDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"files":[`)
	for i, e := range entries {
		if i > 0 {
			fmt.Fprint(w, ",")
		}
		fmt.Fprintf(w, "%q", e.Name())
	}
	fmt.Fprint(w, "]}\n")
}

func unzipHandler(w http.ResponseWriter, r *http.Request) {
	// VULN: archive size not limited
	file, hdr, err := r.FormFile("archive")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer file.Close()

	tmp, err := os.CreateTemp("", "upload-*.zip")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := io.Copy(tmp, file); err != nil { // VULN: no size cap
		tmp.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmp.Close()

	zr, err := zip.OpenReader(tmpName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer zr.Close()

	dest := filepath.Join(uploadDir, strings.TrimSuffix(hdr.Filename, ".zip"))
	if err := os.MkdirAll(dest, 0o755); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	extracted := 0
	for _, f := range zr.File {
		// VULN: Zip Slip. `f.Name` is fully attacker-controlled and commonly
		// contains "../../..." — filepath.Join happily walks out of `dest`.
		// gosec: G305 (file traversal when extracting zip archive)
		target := filepath.Join(dest, f.Name)

		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		rc, err := f.Open()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out, err := os.Create(target) // VULN: arbitrary write path
		if err != nil {
			rc.Close()
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// VULN: no per-entry / total uncompressed size cap -> zip bomb
		// (gosec: G110 potential DoS via decompression bomb)
		_, _ = io.Copy(out, rc)
		out.Close()
		rc.Close()
		extracted++
	}

	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "extracted %d entries into %s\n", extracted, dest)
}
