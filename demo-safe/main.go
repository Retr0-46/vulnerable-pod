package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	pathpkg "path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	listenAddr = ":8080"
	uploadDir  = "./data/uploads"

	maxUploadSize    int64 = 50 << 20 // 50 MiB per uploaded file/archive.
	maxMultipartBody int64 = 52 << 20 // File plus multipart framing and fields.
	maxMemory              = 1 << 20  // Keep multipart metadata in memory only.
	maxZipEntries          = 1000
	maxZipEntrySize  int64 = 25 << 20  // 25 MiB uncompressed per archive entry.
	maxZipTotalSize  int64 = 100 << 20 // 100 MiB uncompressed per archive.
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

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	log.Printf("FileBox safe listening on %s (upload dir: %s)", listenAddr, uploadDir)
	log.Fatal(server.ListenAndServe())
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func versionHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "filebox 0.1.0-safe\n")
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html>
<html><body>
<h1>FileBox</h1>
<p>Hardened file upload/download service.</p>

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
  <li><a href="/files">/files</a> &mdash; JSON listing of uploaded files</li>
  <li><a href="/download?file=example.txt">/download?file=example.txt</a></li>
</ul>
</body></html>
`)
}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMultipartBody)
	if err := r.ParseMultipartForm(maxMemory); err != nil {
		http.Error(w, "request is too large or is not a multipart form", statusForBodyError(err))
		return
	}

	file, hdr, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing multipart field file", http.StatusBadRequest)
		return
	}
	defer file.Close()

	name := r.FormValue("name")
	if name == "" {
		name = hdr.Filename
	}
	name, err = safeFileName(name)
	if err != nil {
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return
	}
	destination, err := safeChildPath(uploadDir, name)
	if err != nil {
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return
	}

	temp, err := os.CreateTemp(uploadDir, ".upload-*")
	if err != nil {
		http.Error(w, "could not create temporary file", http.StatusInternalServerError)
		return
	}
	tempName := temp.Name()
	defer os.Remove(tempName)

	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		http.Error(w, "could not prepare temporary file", http.StatusInternalServerError)
		return
	}
	written, copyErr := io.Copy(temp, io.LimitReader(file, maxUploadSize+1))
	closeErr := temp.Close()
	if copyErr != nil || closeErr != nil {
		http.Error(w, "could not save upload", http.StatusInternalServerError)
		return
	}
	if written > maxUploadSize {
		http.Error(w, "file is larger than 50 MiB", http.StatusRequestEntityTooLarge)
		return
	}

	// Rename replaces a regular destination atomically and does not follow a
	// symlink at the destination, unlike opening an attacker-controlled path.
	if err := os.Rename(tempName, destination); err != nil {
		http.Error(w, "could not store upload", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "saved to %s\n", destination)
}

func downloadHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	name, err := safeFileName(r.URL.Query().Get("file"))
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	path, err := safeChildPath(uploadDir, name)
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	file, info, err := openRegularFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		http.Error(w, "could not open file", http.StatusInternalServerError)
		return
	}
	defer file.Close()

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": info.Name(),
	}))

	// The service does not need byte ranges. Ignoring Range avoids expensive
	// multi-range parsing while keeping the existing download endpoint.
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Del("Range")
	http.ServeContent(w, request, info.Name(), info.ModTime(), file)
}

func listHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	entries, err := os.ReadDir(uploadDir)
	if err != nil {
		http.Error(w, "could not list files", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"files":[`)
	first := true
	for _, entry := range entries {
		if !entry.Type().IsRegular() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if !first {
			_, _ = io.WriteString(w, ",")
		}
		first = false
		// JSON string escaping is handled by strconv.Quote.
		_, _ = io.WriteString(w, strconv.Quote(entry.Name()))
	}
	_, _ = io.WriteString(w, "]}\n")
}

func unzipHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMultipartBody)
	file, hdr, err := r.FormFile("archive")
	if err != nil {
		http.Error(w, "archive is missing or too large", statusForBodyError(err))
		return
	}
	defer file.Close()

	temp, err := os.CreateTemp(uploadDir, ".archive-*")
	if err != nil {
		http.Error(w, "could not create temporary archive", http.StatusInternalServerError)
		return
	}
	tempName := temp.Name()
	defer os.Remove(tempName)

	written, copyErr := io.Copy(temp, io.LimitReader(file, maxUploadSize+1))
	closeErr := temp.Close()
	if copyErr != nil || closeErr != nil {
		http.Error(w, "could not save archive", http.StatusInternalServerError)
		return
	}
	if written > maxUploadSize {
		http.Error(w, "archive is larger than 50 MiB", http.StatusRequestEntityTooLarge)
		return
	}

	zr, err := zip.OpenReader(tempName)
	if err != nil {
		http.Error(w, "invalid zip archive", http.StatusBadRequest)
		return
	}
	defer zr.Close()
	if len(zr.File) > maxZipEntries {
		http.Error(w, "archive contains too many entries", http.StatusBadRequest)
		return
	}

	destName, err := archiveDirectoryName(hdr.Filename)
	if err != nil {
		http.Error(w, "invalid archive name", http.StatusBadRequest)
		return
	}
	dest, err := safeChildPath(uploadDir, destName)
	if err != nil {
		http.Error(w, "invalid archive name", http.StatusBadRequest)
		return
	}
	// Mkdir, rather than MkdirAll, prevents an existing symlink from being
	// followed as the extraction root.
	if err := os.Mkdir(dest, 0o755); err != nil {
		if errors.Is(err, os.ErrExist) {
			http.Error(w, "an extraction directory with that name already exists", http.StatusConflict)
			return
		}
		http.Error(w, "could not create extraction directory", http.StatusInternalServerError)
		return
	}
	removeDestination := true
	defer func() {
		if removeDestination {
			_ = os.RemoveAll(dest)
		}
	}()

	var total uint64
	extracted := 0
	for _, entry := range zr.File {
		target, err := safeArchivePath(dest, entry.Name)
		if err != nil {
			http.Error(w, "archive contains an unsafe path", http.StatusBadRequest)
			return
		}
		if entry.FileInfo().Mode()&os.ModeSymlink != 0 {
			http.Error(w, "symbolic links are not allowed in archives", http.StatusBadRequest)
			return
		}

		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				http.Error(w, "could not create archive directory", http.StatusInternalServerError)
				return
			}
			continue
		}
		if entry.UncompressedSize64 > uint64(maxZipEntrySize) || entry.UncompressedSize64 > uint64(maxZipTotalSize) {
			http.Error(w, "archive expands beyond the configured limit", http.StatusRequestEntityTooLarge)
			return
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			http.Error(w, "could not create archive directory", http.StatusInternalServerError)
			return
		}
		remaining := int64(uint64(maxZipTotalSize) - total)
		entryLimit := maxZipEntrySize
		if remaining < entryLimit {
			entryLimit = remaining
		}
		written, err := extractEntry(entry, target, entryLimit)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errArchiveSizeLimit) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, err.Error(), status)
			return
		}
		total += uint64(written)
		extracted++
	}

	removeDestination = false
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "extracted %d entries into %s\n", extracted, dest)
}

var errArchiveSizeLimit = errors.New("archive entry is too large")

func extractEntry(entry *zip.File, target string, maxSize int64) (int64, error) {
	rc, err := entry.Open()
	if err != nil {
		return 0, errors.New("could not open archive entry")
	}
	defer rc.Close()

	temp, err := os.CreateTemp(filepath.Dir(target), ".extract-*")
	if err != nil {
		return 0, errors.New("could not create extracted file")
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return 0, errors.New("could not prepare extracted file")
	}
	written, copyErr := io.Copy(temp, io.LimitReader(rc, maxSize+1))
	closeErr := temp.Close()
	if copyErr != nil || closeErr != nil {
		return 0, errors.New("could not extract archive entry")
	}
	if written > maxSize {
		return 0, errArchiveSizeLimit
	}
	if err := os.Rename(tempName, target); err != nil {
		return 0, errors.New("could not store extracted file")
	}
	return written, nil
}

func archiveDirectoryName(filename string) (string, error) {
	name, err := safeFileName(filename)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(filepath.Ext(name), ".zip") {
		name = strings.TrimSuffix(name, filepath.Ext(name))
	}
	return safeFileName(name)
}

func safeFileName(name string) (string, error) {
	if name == "" || name == "." || name == ".." || !utf8.ValidString(name) {
		return "", errors.New("invalid file name")
	}
	if filepath.IsAbs(name) || filepath.VolumeName(name) != "" || filepath.Base(name) != name {
		return "", errors.New("invalid file name")
	}
	if strings.ContainsAny(name, `/\\:`) || strings.HasPrefix(name, ".") {
		return "", errors.New("invalid file name")
	}
	for _, char := range name {
		if unicode.IsControl(char) {
			return "", errors.New("invalid file name")
		}
	}
	return name, nil
}

func safeChildPath(root, name string) (string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	target, err := filepath.Abs(filepath.Join(rootAbs, name))
	if err != nil {
		return "", err
	}
	if !within(rootAbs, target) {
		return "", errors.New("path escapes storage directory")
	}
	return target, nil
}

func safeArchivePath(root, archiveName string) (string, error) {
	if archiveName == "" || strings.ContainsRune(archiveName, '\x00') {
		return "", errors.New("unsafe archive path")
	}
	normalized := strings.ReplaceAll(archiveName, `\`, "/")
	clean := pathpkg.Clean(normalized)
	if pathpkg.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("unsafe archive path")
	}
	firstPart := strings.SplitN(clean, "/", 2)[0]
	if strings.Contains(firstPart, ":") {
		return "", errors.New("unsafe archive path")
	}
	return safeChildPath(root, filepath.FromSlash(clean))
}

func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, os.ErrNotExist
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, os.ErrNotExist
	}
	return file, openedInfo, nil
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

func statusForBodyError(err error) int {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}
