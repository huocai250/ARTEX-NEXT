package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// requireSymlinkSupport lets containment tests run wherever symlinks are
// available while not treating missing Windows symlink privileges as a product
// regression. The production code remains compiled and covered by the other
// file-tool tests on those hosts.
func requireSymlinkSupport(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "link")); err != nil {
		t.Skipf("symbolic links are unavailable to this test process: %v", err)
	}
}
