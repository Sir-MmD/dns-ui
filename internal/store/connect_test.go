package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func openTest(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestClientByConnectKey(t *testing.T) {
	d := openTest(t)
	key := RandomAlnum(24)
	if len(key) != 24 {
		t.Fatalf("key length %d", len(key))
	}
	c := &Client{Name: "Office", Enabled: true, IPs: []string{"198.51.100.7"}, ConnectKey: key, ConnectIP: "198.51.100.7", Reset: "month"}
	if err := d.SaveClient(c); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := d.ClientByConnectKey(key)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.ID != c.ID || got.ConnectKey != key || got.ConnectIP != "198.51.100.7" {
		t.Fatalf("got %+v", got)
	}
	if _, err := d.ClientByConnectKey("wrong"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := d.ClientByConnectKey(""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty key: %v", err)
	}
}

func TestClientWithoutKeyDoesNotMatch(t *testing.T) {
	d := openTest(t)
	if err := d.SaveClient(&Client{Name: "Old", Enabled: true, IPs: []string{"198.51.100.8"}, Reset: "month"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := d.ClientByConnectKey(""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty key matched a client with no key: %v", err)
	}
}
