package intercept

import (
	"runtime"
	"testing"
)

// The script-capture fixtures below model POSIX shells, source/cd semantics,
// executable-bit PATH lookup and GNU/BSD sed. Those are not valid expectations
// for a native Windows host without those tools. Production parsers still run
// through the platform-neutral tests in this package.
func requireUnixReviewEnvironment(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fixture requires a POSIX shell and sed toolchain")
	}
}
