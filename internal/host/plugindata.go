package host

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// The business library's file capability: a handle-style set
// of eight operations (open, read, write, seek, close,
// delete, list, size)
// over one designated directory, the plugin's own file area
// inside the node's data area. The area is encrypted by where
// it sits: the node's data area is the encrypted mount, and
// the plugin's directory is a dedicated subdirectory of it, so
// bytes the plugin stores rest under the same encryption as
// every other byte of node data. The deployment designates
// the directory through RATLS_HOST_PLUGIN_DATA_DIR; when it
// does not, the capability does not exist and every entry
// refuses by name.
//
// There is no path in this interface. The plugin names a
// file, never a location: a name is a single file name, and
// the host joins it to the area's root itself. Name
// validation is the fence, and it is a hard boundary: an
// empty name, "." or "..", a name carrying a forward or
// backward separator, or a name carrying an embedded NUL is
// refused outright, each by name. What the plugin cannot name
// it cannot reach: there is no traversal because there is no
// path to traverse. A symlink planted inside the area is
// refused too: the plugin has no way to create one through
// this interface, so a symlink found there came from outside
// it, and the host does not follow it.
//
// The operations are plain local file work: they call nothing
// back into the business library, so they are safe from
// inside event callbacks, and handles are safe under
// concurrent use for different files (operations on one
// handle are the caller's own ordering responsibility, as
// with client sends).

var errPluginDataNotConfigured = errors.New("the plugin file capability is unavailable: no plugin data directory is configured on this node (RATLS_HOST_PLUGIN_DATA_DIR is not set)")

// File open flags: the POSIX open flags themselves, at
// their standing Linux values, because this interface
// invents no semantics of its own (user ruling: the
// standard form, parameters included). The access mode is
// flags&O_ACCMODE: O_RDONLY (0), O_WRONLY (1) or O_RDWR
// (2); the only other flags admitted are O_CREAT, O_TRUNC
// and O_APPEND. The host passes the admitted flags to the
// operating system unchanged.
const (
	fileOAccmode = 0x03
	fileORdonly  = 0x00
	fileOWronly  = 0x01
	fileORdwr    = 0x02
	fileOCreat   = 0x40
	fileOTrunc   = 0x200
	fileOAppend  = 0x400
	fileOKnown   = fileOAccmode | fileOCreat | fileOTrunc | fileOAppend
	fileNameMax  = 255
)

// validateFileName is the fence: the one check every
// name-taking entry runs before anything touches the disk.
func validateFileName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("file name is empty: name a file inside the plugin data directory")
	case name == "." || name == "..":
		return fmt.Errorf("file name %q is a dot segment, not a file name: names in the plugin data directory are plain file names, with no path of any kind", name)
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("file name %q carries a path separator: names in the plugin data directory are plain file names, with no path of any kind", name)
	case strings.ContainsRune(name, '\x00'):
		return fmt.Errorf("file name carries an embedded NUL byte: names in the plugin data directory are plain file names")
	case len(name) > fileNameMax:
		return fmt.Errorf("file name is %d bytes, over the %d-byte limit for a file name", len(name), fileNameMax)
	}
	return nil
}

type pluginDataStore struct {
	root string

	mu      sync.Mutex
	next    uint64
	handles map[uint64]*os.File
}

// newPluginDataStore opens the plugin's file area at dir,
// creating it when it does not exist yet. dir is the
// deployment's designation (RATLS_HOST_PLUGIN_DATA_DIR): it
// must sit inside the node's data area, which is what makes
// the area encrypted; the host cannot see the mount table
// from inside, so the designation is the deployment's part of
// the contract, stated in the configuration documentation.
func newPluginDataStore(dir string) (*pluginDataStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("plugin data directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create plugin data directory %s: %w", dir, err)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin data directory %s: %w", dir, err)
	}
	return &pluginDataStore{root: root, handles: make(map[uint64]*os.File)}, nil
}

// path joins a validated name to the area root and applies
// the symlink rule: an existing entry that is a symlink, or
// anything other than a regular file, is refused.
func (s *pluginDataStore) path(name string) (string, error) {
	if err := validateFileName(name); err != nil {
		return "", err
	}
	p := filepath.Join(s.root, name)
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("file %q is a symbolic link: the plugin file capability does not follow symbolic links", name)
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("file %q is not a regular file", name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return p, nil
}

func (s *pluginDataStore) open(name string, flags int) (uint64, error) {
	if flags&^fileOKnown != 0 {
		return 0, fmt.Errorf("file open flags %#x carry flags this interface does not admit: the access mode (O_RDONLY, O_WRONLY or O_RDWR) plus O_CREAT, O_TRUNC and O_APPEND are the whole set", flags)
	}
	accmode := flags & fileOAccmode
	if accmode == fileOAccmode {
		return 0, fmt.Errorf("file open flags %#x carry the invalid access mode 3: name O_RDONLY (0), O_WRONLY (1) or O_RDWR (2)", flags)
	}
	if flags&fileOAppend != 0 && accmode == fileORdonly {
		return 0, fmt.Errorf("file open flag O_APPEND requires write access (O_WRONLY or O_RDWR)")
	}
	if flags&fileOTrunc != 0 && accmode == fileORdonly {
		return 0, fmt.Errorf("file open flag O_TRUNC requires write access (O_WRONLY or O_RDWR)")
	}
	p, err := s.path(name)
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(p, flags, 0o600)
	if err != nil {
		return 0, err
	}
	// The open itself must not have followed a symlink that
	// raced in after the check above: verify the opened file
	// is the regular file the name denotes.
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return 0, fmt.Errorf("file %q is not a regular file", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	h := s.next
	s.handles[h] = f
	return h, nil
}

func (s *pluginDataStore) file(handle uint64) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.handles[handle]
	if !ok {
		return nil, fmt.Errorf("file handle %d is unknown or already closed", handle)
	}
	return f, nil
}

func (s *pluginDataStore) read(handle uint64, buf []byte) (int, error) {
	f, err := s.file(handle)
	if err != nil {
		return 0, err
	}
	// End of file is a position, not a failure: it reads as
	// zero bytes and no error, per the contract.
	n, err := f.Read(buf)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

func (s *pluginDataStore) write(handle uint64, data []byte) (int, error) {
	f, err := s.file(handle)
	if err != nil {
		return 0, err
	}
	return f.Write(data)
}

func (s *pluginDataStore) seek(handle uint64, offset int64, whence int) (int64, error) {
	if whence != io.SeekStart && whence != io.SeekCurrent && whence != io.SeekEnd {
		return 0, fmt.Errorf("file seek whence %d is not one of start (0), current (1) or end (2)", whence)
	}
	f, err := s.file(handle)
	if err != nil {
		return 0, err
	}
	// The bounds behaviour is the operating system's, stated
	// here because the contract promises it: a seek whose
	// resulting position would be negative fails and leaves
	// the position unchanged; a seek past the end of the
	// file succeeds, a read there returns end of file at
	// once, and a write there extends the file with a
	// zero-filled gap.
	return f.Seek(offset, whence)
}

func (s *pluginDataStore) size(handle uint64) (int64, error) {
	f, err := s.file(handle)
	if err != nil {
		return 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func (s *pluginDataStore) closeHandle(handle uint64) error {
	s.mu.Lock()
	f, ok := s.handles[handle]
	if ok {
		delete(s.handles, handle)
	}
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("file handle %d is unknown or already closed", handle)
	}
	return f.Close()
}

func (s *pluginDataStore) delete(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// list returns the area's file names, sorted, and nothing
// else: no paths, no metadata. Entries that are not regular
// files (a planted symlink, a directory) are not the
// plugin's files and are not reported.
func (s *pluginDataStore) list() ([]string, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// The shared helpers behind both bindings: they answer from
// frameworkServices.data, which Run installs only when the
// deployment configured the plugin data directory.

func pluginFileStore() (*pluginDataStore, error) {
	s := frameworkServices.data
	if s == nil {
		return nil, errPluginDataNotConfigured
	}
	return s, nil
}

func pluginFileOpen(name string, flags int) (uint64, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.open(name, flags)
}

func pluginFileRead(handle uint64, buf []byte) (int, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.read(handle, buf)
}

func pluginFileWrite(handle uint64, data []byte) (int, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.write(handle, data)
}

func pluginFileSeek(handle uint64, offset int64, whence int) (int64, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.seek(handle, offset, whence)
}

func pluginFileSize(handle uint64) (int64, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.size(handle)
}

func pluginFileClose(handle uint64) error {
	s, err := pluginFileStore()
	if err != nil {
		return err
	}
	return s.closeHandle(handle)
}

func pluginFileDelete(name string) error {
	s, err := pluginFileStore()
	if err != nil {
		return err
	}
	return s.delete(name)
}

func pluginFileList() ([]string, error) {
	s, err := pluginFileStore()
	if err != nil {
		return nil, err
	}
	return s.list()
}
