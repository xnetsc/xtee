package host

import (
	"errors"

	"github.com/rqlite/rqlite/v10/internal/plugindata"
)

// The business library's file capability: the store itself
// lives in internal/plugindata, the one implementation both
// forms of the plugin interface serve their file entries
// from (Segment 46's extraction: the second form's library
// package cannot import this package, so the store moved to
// a package both forms import, and this package keeps only
// the answering layer below). What stands here is that
// layer: the helpers behind both of this form's bindings,
// answering from frameworkServices.data, which Run installs
// only when the deployment configured the plugin data
// directory (RATLS_HOST_PLUGIN_DATA_DIR); the unconfigured
// state refuses by name, with the words below.

var errPluginDataNotConfigured = errors.New("the plugin file capability is unavailable: no plugin data directory is configured on this node (RATLS_HOST_PLUGIN_DATA_DIR is not set)")

func pluginFileStore() (*plugindata.Store, error) {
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
	return s.Open(name, flags)
}

func pluginFileRead(handle uint64, buf []byte) (int, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.Read(handle, buf)
}

func pluginFileWrite(handle uint64, data []byte) (int, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.Write(handle, data)
}

func pluginFileSeek(handle uint64, offset int64, whence int) (int64, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.Seek(handle, offset, whence)
}

func pluginFileSize(handle uint64) (int64, error) {
	s, err := pluginFileStore()
	if err != nil {
		return 0, err
	}
	return s.Size(handle)
}

func pluginFileClose(handle uint64) error {
	s, err := pluginFileStore()
	if err != nil {
		return err
	}
	return s.CloseHandle(handle)
}

func pluginFileDelete(name string) error {
	s, err := pluginFileStore()
	if err != nil {
		return err
	}
	return s.Delete(name)
}

func pluginFileList() ([]string, error) {
	s, err := pluginFileStore()
	if err != nil {
		return nil, err
	}
	return s.List()
}
