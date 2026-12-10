package panel

import (
	"path/filepath"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func testWeb(t *testing.T) *webServer {
	t.Helper()
	d, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return &webServer{p: &Panel{DB: d}}
}
