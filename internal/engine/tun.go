package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The TUN side runs xray-core with a TUN inbound. It is independent of the Layer 7 and Layer 4
// forwarding: those keep working, and a config change restarts only xray-core.
type xrayTun struct {
	log *slog.Logger
	dir string

	mu      sync.Mutex
	cmd     *exec.Cmd
	key     string
	since   time.Time
	lastErr string
	done    chan struct{}
}

func newTun(log *slog.Logger, dir string) *xrayTun {
	if dir == "" {
		dir = os.TempDir()
	}
	return &xrayTun{log: log, dir: dir}
}

func (t *xrayTun) status() TunStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := TunStatus{Running: t.cmd != nil, Error: t.lastErr}
	if !t.since.IsZero() {
		s.Since = t.since.Unix()
	}
	return s
}

func (t *xrayTun) close() {
	t.mu.Lock()
	t.stopLocked()
	t.mu.Unlock()
}

// apply starts, restarts or stops xray-core for a config. A nil config turns it off.
func (t *xrayTun) apply(c *TunConf) error {
	t.mu.Lock()
	if c == nil {
		t.stopLocked()
		t.lastErr = ""
		t.mu.Unlock()
		return nil
	}
	if err := checkTun(c); err != nil {
		t.stopLocked()
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	doc, err := tunJSON(c)
	if err != nil {
		t.stopLocked()
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	bin := strings.TrimSpace(c.Binary)
	if bin == "" {
		bin = "xray"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		t.stopLocked()
		t.lastErr = "the xray-core binary " + bin + " was not found"
		t.mu.Unlock()
		return errors.New(t.lastErr)
	}
	key := hashTun(path, doc)
	if t.cmd != nil && t.key == key {
		t.lastErr = ""
		t.mu.Unlock()
		return nil
	}
	t.stopLocked()
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	file := filepath.Join(t.dir, "xray-tun.json")
	if err := os.WriteFile(file, doc, 0o600); err != nil {
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	cmd := exec.Command(path, "run", "-c", file)
	tail := &tailWriter{max: 4096}
	cmd.Stdout, cmd.Stderr = tail, tail
	if err := cmd.Start(); err != nil {
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	done := make(chan struct{})
	t.cmd, t.key, t.since, t.lastErr, t.done = cmd, key, time.Now(), "", done
	go t.watch(cmd, done, tail)
	t.log.Info("xray-core TUN started", "comp", "tun", "interface", c.Interface, "binary", path)
	t.mu.Unlock()

	// A config xray-core refuses exits within a moment. Report that as an apply error instead
	// of leaving an apparently running tunnel behind.
	select {
	case <-done:
		msg := strings.TrimSpace(tail.String())
		if msg == "" {
			msg = "xray-core stopped at once"
		}
		return errors.New(msg)
	case <-time.After(750 * time.Millisecond):
		return nil
	}
}

// watch reaps the process and records why it stopped.
func (t *xrayTun) watch(cmd *exec.Cmd, done chan struct{}, tail *tailWriter) {
	err := cmd.Wait()
	// before the lock: stopLocked waits here while it holds the lock
	close(done)
	msg := strings.TrimSpace(tail.String())
	if msg == "" && err != nil {
		msg = err.Error()
	}
	t.mu.Lock()
	if t.cmd == cmd {
		t.cmd, t.done, t.key = nil, nil, ""
		t.lastErr = "xray-core stopped"
		if msg != "" {
			t.lastErr += ": " + msg
		}
		t.log.Error("xray-core stopped", "comp", "tun", "err", msg)
	}
	t.mu.Unlock()
}

// stopLocked stops the process and waits until it has exited, so a new one can take the same
// interface. SIGTERM lets xray-core remove the routes it added; a process that ignores it is
// killed.
func (t *xrayTun) stopLocked() {
	if t.cmd == nil {
		return
	}
	cmd, done := t.cmd, t.done
	t.cmd, t.done, t.key, t.since = nil, nil, "", time.Time{}
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if done == nil {
		_ = cmd.Process.Kill()
		return
	}
	select {
	case <-done:
		return
	case <-time.After(2 * time.Second):
	}
	_ = cmd.Process.Kill()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func checkTun(c *TunConf) error {
	if c.MTU < 0 || (c.MTU > 0 && (c.MTU < 576 || c.MTU > 65535)) {
		return errors.New("the TUN MTU must be between 576 and 65535")
	}
	if c.Interface != "" && !tunName.MatchString(c.Interface) {
		return errors.New("the TUN interface name must be 1 to 15 letters, digits, dots, dashes or underscores")
	}
	return nil
}

func hashTun(path string, doc []byte) string {
	h := sha256.New()
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write(doc)
	return hex.EncodeToString(h.Sum(nil))
}

// tunJSON builds the xray-core configuration. Outbounds and Routing are the admin's JSON,
// used as they are; everything the TUN inbound needs is filled in here.
func tunJSON(c *TunConf) ([]byte, error) {
	name := strings.TrimSpace(c.Interface)
	if name == "" {
		name = "xray0"
	}
	mtu := c.MTU
	if mtu == 0 {
		mtu = 1500
	}
	settings := map[string]any{"name": name, "mtu": mtu}
	var gateway, dns []string
	for _, s := range c.Gateway {
		if s = strings.TrimSpace(s); s != "" {
			gateway = append(gateway, s)
		}
	}
	for _, s := range c.DNS {
		if s = strings.TrimSpace(s); s != "" {
			dns = append(dns, s)
		}
	}
	if len(gateway) > 0 {
		settings["gateway"] = gateway
	}
	if len(dns) > 0 {
		settings["dns"] = dns
	}
	if c.AutoRoute {
		settings["autoSystemRoutingTable"] = []string{"0.0.0.0/0", "::/0"}
	}
	var outbounds any = []map[string]string{{"protocol": "freedom", "tag": "direct"}}
	if s := strings.TrimSpace(c.Outbounds); s != "" {
		var arr []json.RawMessage
		if err := json.Unmarshal([]byte(s), &arr); err != nil {
			return nil, errors.New("outbounds must be a JSON array of xray outbounds")
		}
		outbounds = arr
	}
	doc := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"tag": "dns-ui-tun", "protocol": "tun", "settings": settings}},
		"outbounds": outbounds,
	}
	if s := strings.TrimSpace(c.Routing); s != "" {
		var routing map[string]any
		if err := json.Unmarshal([]byte(s), &routing); err != nil {
			return nil, errors.New("routing must be a JSON object")
		}
		doc["routing"] = routing
	}
	return json.MarshalIndent(doc, "", "  ")
}

// tailWriter keeps the end of xray-core's output for error messages.
type tailWriter struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailWriter) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// tunName is a Linux interface name: 15 characters at most.
var tunName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
