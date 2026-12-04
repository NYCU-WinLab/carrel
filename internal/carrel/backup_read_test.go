package carrel

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A backed-up secret is read through the file it was checked on (#1236).
func TestReadSmallFile(t *testing.T) {
	dir := t.TempDir()
	small, big, fifo := filepath.Join(dir, "small"), filepath.Join(dir, "big"), filepath.Join(dir, "fifo")
	_ = os.WriteFile(small, []byte("key"), 0o600)
	_ = os.WriteFile(big, make([]byte, 65), 0o600)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, data, err := readSmallFile(small, 64); err != nil || string(data) != "key" {
		t.Fatalf("small: %q %v", data, err)
	}
	sock := filepath.Join(dir, "sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, path := range []string{big, fifo, dir, sock} {
		if _, _, err := readSmallFile(path, 64); !errors.Is(err, errNotSmallFile) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if _, _, err := readSmallFile(filepath.Join(dir, "none"), 64); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}
