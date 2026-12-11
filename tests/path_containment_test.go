package main

import (
	"path/filepath"
	"testing"
)

func TestSafePathContainment(t *testing.T) {
	root := filepath.Join(t.TempDir(), "uploads")
	outside := filepath.Join(root+"-neighbor", "report.txt")
	outsideRelative, err := filepath.Rel(root, outside)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("upload and download filenames", func(t *testing.T) {
		const valid = "report.txt"
		if got, err := safeFileName(valid); err != nil || got != valid {
			t.Fatalf("safeFileName(%q) = %q, %v; want %q", valid, got, err, valid)
		}
		if _, err := safeFileName(outsideRelative); err == nil {
			t.Fatal("safeFileName accepted a path to the neighboring directory")
		}
	})

	t.Run("storage boundary", func(t *testing.T) {
		const valid = "report.txt"
		want := filepath.Join(root, valid)
		if got, err := safeChildPath(root, valid); err != nil || got != want {
			t.Fatalf("safeChildPath for a file within storage = %q, %v; want %q", got, err, want)
		}
		if _, err := safeChildPath(root, outsideRelative); err == nil {
			t.Fatal("safeChildPath accepted a path to the neighboring directory")
		}
	})

	t.Run("archive entry boundary", func(t *testing.T) {
		const valid = "notes/report.txt"
		want := filepath.Join(root, "notes", "report.txt")
		if got, err := safeArchivePath(root, valid); err != nil || got != want {
			t.Fatalf("safeArchivePath for a nested entry = %q, %v; want %q", got, err, want)
		}
		if _, err := safeArchivePath(root, filepath.ToSlash(outsideRelative)); err == nil {
			t.Fatal("safeArchivePath accepted a path to the neighboring directory")
		}
	})
}
