package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/plugindata"
)

// Store-level tests for the plugin file capability: the
// handle round trip, the name fence (one refusal per named
// case), the symlink rule, persistence across store
// instances over the same directory, and the unconfigured
// refusal the framework helpers answer when no plugin data
// directory was designated.

func TestPluginDataRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := plugindata.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.Open("note.txt", plugindata.OWronly|plugindata.OCreat|plugindata.OTrunc)
	if err != nil {
		t.Fatalf("open for write: %v", err)
	}
	if n, err := s.Write(h, []byte("hello-file")); err != nil || n != len("hello-file") {
		t.Fatalf("write = %d, %v", n, err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "note.txt")); err != nil {
		t.Fatalf("the file is not inside the data directory: %v", err)
	}
	h, err = s.Open("note.txt", plugindata.ORdonly)
	if err != nil {
		t.Fatalf("open for read: %v", err)
	}
	buf := make([]byte, 64)
	n, err := s.Read(h, buf)
	if err != nil || string(buf[:n]) != "hello-file" {
		t.Fatalf("read = %q, %v", buf[:n], err)
	}
	if n, err := s.Read(h, buf); err != nil || n != 0 {
		t.Fatalf("read at end of file = %d, %v, want 0 and no error", n, err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := s.Read(h, buf); err == nil {
		t.Fatal("read on a closed handle succeeded")
	}
	names, err := s.List()
	if err != nil || len(names) != 1 || names[0] != "note.txt" {
		t.Fatalf("list = %v, %v", names, err)
	}
	if err := s.Delete("note.txt"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if names, _ := s.List(); len(names) != 0 {
		t.Fatalf("list after delete = %v", names)
	}
	if err := s.Delete("note.txt"); err == nil {
		t.Fatal("deleting a missing file succeeded")
	}
}

// The fence, one refusal per case the user named: "..", ".",
// a forward separator, a backward separator, an empty name,
// and an embedded NUL. Each is refused at open and at delete,
// before anything touches the disk.
func TestPluginDataNameFence(t *testing.T) {
	s, err := plugindata.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"dotdot":         "..",
		"dot":            ".",
		"forward slash":  "a/b",
		"backslash":      `a\b`,
		"empty":          "",
		"embedded NUL":   "a\x00b",
		"traversal form": "../escape.txt",
		"absolute form":  "/etc/passwd",
	}
	for label, name := range cases {
		if _, err := s.Open(name, plugindata.ORdonly); err == nil {
			t.Errorf("%s: open of %q succeeded, want refusal", label, name)
		}
		if _, err := s.Open(name, plugindata.OWronly|plugindata.OCreat); err == nil {
			t.Errorf("%s: creating open of %q succeeded, want refusal", label, name)
		}
		if err := s.Delete(name); err == nil {
			t.Errorf("%s: delete of %q succeeded, want refusal", label, name)
		}
	}
}

// A symlink planted inside the area, pointing outside it, is
// not followed: open and delete refuse it, and list does not
// report it.
func TestPluginDataSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "planted.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	s, err := plugindata.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("planted.txt", plugindata.ORdonly); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("open of a planted symlink = %v, want a symbolic-link refusal", err)
	}
	if err := s.Delete("planted.txt"); err == nil {
		t.Fatal("delete of a planted symlink succeeded")
	}
	names, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if n == "planted.txt" {
			t.Fatal("list reported the planted symlink")
		}
	}
}

// Persistence: bytes written through one store instance are
// read back by a fresh instance over the same directory (the
// restart case), and nothing exists outside the directory.
func TestPluginDataPersistsAcrossStores(t *testing.T) {
	dir := t.TempDir()
	s1, err := plugindata.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s1.Open("state.bin", plugindata.OWronly|plugindata.OCreat|plugindata.OTrunc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Write(h, []byte{0x01, 0x02, 0x00, 0xff}); err != nil {
		t.Fatal(err)
	}
	if err := s1.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	s2, err := plugindata.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err = s2.Open("state.bin", plugindata.ORdonly)
	if err != nil {
		t.Fatalf("reopen after restart: %v", err)
	}
	buf := make([]byte, 16)
	n, err := s2.Read(h, buf)
	if err != nil || n != 4 || buf[0] != 0x01 || buf[1] != 0x02 || buf[2] != 0x00 || buf[3] != 0xff {
		t.Fatalf("read back = %d bytes %v, %v", n, buf[:n], err)
	}
	if err := s2.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.bin" {
		t.Fatalf("directory holds %v, want exactly state.bin", entries)
	}
}

// With no plugin data directory designated, every framework
// helper refuses by name: the capability does not exist.
func TestPluginDataUnconfigured(t *testing.T) {
	saved := frameworkServices.data
	frameworkServices.data = nil
	defer func() { frameworkServices.data = saved }()
	if _, err := pluginFileOpen("x.txt", plugindata.ORdonly); err == nil || !strings.Contains(err.Error(), "RATLS_HOST_PLUGIN_DATA_DIR") {
		t.Fatalf("open unconfigured = %v", err)
	}
	if _, err := pluginFileRead(1, make([]byte, 1)); err == nil {
		t.Fatal("read unconfigured succeeded")
	}
	if _, err := pluginFileWrite(1, []byte("x")); err == nil {
		t.Fatal("write unconfigured succeeded")
	}
	if err := pluginFileClose(1); err == nil {
		t.Fatal("close unconfigured succeeded")
	}
	if err := pluginFileDelete("x.txt"); err == nil {
		t.Fatal("delete unconfigured succeeded")
	}
	if _, err := pluginFileSeek(1, 0, 0); err == nil {
		t.Fatal("seek unconfigured succeeded")
	}
	if _, err := pluginFileSize(1); err == nil {
		t.Fatal("size unconfigured succeeded")
	}
	if _, err := pluginFileList(); err == nil {
		t.Fatal("list unconfigured succeeded")
	}
}

// Open-flag discipline: unknown flags and access-less opens
// are refused, and a file that does not exist cannot be
// opened for read.
func TestPluginDataOpenFlags(t *testing.T) {
	s, err := plugindata.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("x.txt", 3); err == nil {
		t.Fatal("open with the invalid access mode 3 succeeded")
	}
	if _, err := s.Open("x.txt", plugindata.ORdonly|0x10000); err == nil {
		t.Fatal("open with an unknown flag succeeded")
	}
	if _, err := s.Open("missing.txt", plugindata.ORdonly); err == nil {
		t.Fatal("read-open of a missing file succeeded")
	}
	if _, err := s.Open("x.txt", plugindata.OAppend); err == nil {
		t.Fatal("append without write access succeeded")
	}
}

// Seek and size: the position moves by all three bases, the
// size follows writes, and the out-of-bounds behaviour is
// the stated one: a seek to a negative position fails and
// leaves the position unchanged, a seek past the end
// succeeds, reads there are end of file at once, and a
// write there extends the file with a zero-filled gap.
func TestPluginDataSeekAndSize(t *testing.T) {
	s, err := plugindata.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.Open("digits.txt", plugindata.ORdwr|plugindata.OCreat|plugindata.OTrunc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(h, []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if size, err := s.Size(h); err != nil || size != 10 {
		t.Fatalf("size = %d, %v, want 10", size, err)
	}
	buf := make([]byte, 16)
	if pos, err := s.Seek(h, 0, 0); err != nil || pos != 0 {
		t.Fatalf("seek to start = %d, %v", pos, err)
	}
	if n, err := s.Read(h, buf[:3]); err != nil || string(buf[:n]) != "012" {
		t.Fatalf("read after seek to start = %q, %v", buf[:n], err)
	}
	if pos, err := s.Seek(h, 2, 1); err != nil || pos != 5 {
		t.Fatalf("seek current +2 = %d, %v, want 5", pos, err)
	}
	if n, err := s.Read(h, buf[:2]); err != nil || string(buf[:n]) != "56" {
		t.Fatalf("read after current seek = %q, %v", buf[:n], err)
	}
	if pos, err := s.Seek(h, -3, 2); err != nil || pos != 7 {
		t.Fatalf("seek end -3 = %d, %v, want 7", pos, err)
	}
	if n, err := s.Read(h, buf); err != nil || string(buf[:n]) != "789" {
		t.Fatalf("read after end seek = %q, %v", buf[:n], err)
	}
	// A seek to a negative position fails, and the position
	// (here: end of file, 10) does not move.
	if _, err := s.Seek(h, -1, 0); err == nil {
		t.Fatal("seek to a negative position succeeded")
	}
	if pos, err := s.Seek(h, 0, 1); err != nil || pos != 10 {
		t.Fatalf("position after the refused seek = %d, %v, want 10", pos, err)
	}
	if _, err := s.Seek(h, 0, 3); err == nil {
		t.Fatal("seek with an unknown whence succeeded")
	}
	// Past the end: the seek succeeds, a read is end of file
	// at once, and a write extends the file over a
	// zero-filled gap.
	if pos, err := s.Seek(h, 100, 0); err != nil || pos != 100 {
		t.Fatalf("seek past end = %d, %v, want 100", pos, err)
	}
	if n, err := s.Read(h, buf); err != nil || n != 0 {
		t.Fatalf("read past end = %d, %v, want 0", n, err)
	}
	if _, err := s.Write(h, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if size, err := s.Size(h); err != nil || size != 101 {
		t.Fatalf("size after gap write = %d, %v, want 101", size, err)
	}
	if _, err := s.Seek(h, 50, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(h, buf[:1]); err != nil || n != 1 || buf[0] != 0 {
		t.Fatalf("gap byte = %d, %v, want one zero byte", buf[0], err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Size(h); err == nil {
		t.Fatal("size on a closed handle succeeded")
	}
	if _, err := s.Seek(h, 0, 0); err == nil {
		t.Fatal("seek on a closed handle succeeded")
	}
}

// Open modes, each with its standing semantics: read-only,
// write-only, read-write, create, truncate and append.
// Access the mode does not carry fails; create decides
// whether a missing file may appear; truncate empties an
// existing file at open; append puts every write at the end
// whatever the position was set to.
func TestPluginDataOpenModes(t *testing.T) {
	s, err := plugindata.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Create plus write-only: the file appears.
	h, err := s.Open("modes.txt", plugindata.OWronly|plugindata.OCreat|plugindata.OTrunc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(h, []byte("abcdefgh")); err != nil {
		t.Fatal(err)
	}
	// A write-only handle cannot be read.
	if _, err := s.Read(h, make([]byte, 1)); err == nil {
		t.Fatal("read on a write-only handle succeeded")
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	// Read-only: reads land, writes fail.
	h, err = s.Open("modes.txt", plugindata.ORdonly)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, err := s.Read(h, buf); err != nil || string(buf[:n]) != "abcdefgh" {
		t.Fatalf("read-only read = %q, %v", buf[:n], err)
	}
	if _, err := s.Write(h, []byte("x")); err == nil {
		t.Fatal("write on a read-only handle succeeded")
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	// Read-write: both directions on one handle.
	h, err = s.Open("modes.txt", plugindata.ORdwr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Seek(h, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(h, []byte("XY")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Seek(h, 0, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(h, buf); err != nil || string(buf[:n]) != "XYcdefgh" {
		t.Fatalf("read-write read back = %q, %v", buf[:n], err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	// Without create, a missing file refuses; with create it
	// appears empty.
	if _, err := s.Open("new.txt", plugindata.OWronly); err == nil {
		t.Fatal("write-open of a missing file without create succeeded")
	}
	h, err = s.Open("new.txt", plugindata.OWronly|plugindata.OCreat)
	if err != nil {
		t.Fatal(err)
	}
	if size, err := s.Size(h); err != nil || size != 0 {
		t.Fatalf("created file size = %d, %v, want 0", size, err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	// Truncate empties an existing file at open.
	h, err = s.Open("modes.txt", plugindata.OWronly|plugindata.OTrunc)
	if err != nil {
		t.Fatal(err)
	}
	if size, err := s.Size(h); err != nil || size != 0 {
		t.Fatalf("size after truncate-open = %d, %v, want 0", size, err)
	}
	if _, err := s.Write(h, []byte("zz")); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	// Append: the position is set to the start, and the
	// write still lands at the end.
	h, err = s.Open("modes.txt", plugindata.OWronly|plugindata.OAppend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Seek(h, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(h, []byte("!")); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	h, err = s.Open("modes.txt", plugindata.ORdonly)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(h, buf); err != nil || string(buf[:n]) != "zz!" {
		t.Fatalf("content after append = %q, %v, want zz!", buf[:n], err)
	}
	if err := s.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	// Truncate and append without write access refuse.
	if _, err := s.Open("modes.txt", plugindata.ORdonly|plugindata.OTrunc); err == nil {
		t.Fatal("truncate with read-only access succeeded")
	}
	if _, err := s.Open("modes.txt", plugindata.ORdonly|plugindata.OAppend); err == nil {
		t.Fatal("append with read-only access succeeded")
	}
}
