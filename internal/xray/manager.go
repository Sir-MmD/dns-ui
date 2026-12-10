package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// TunnelStatus describes the live state of one Xray TUN tunnel node.
type TunnelStatus struct {
	Running bool
	IfaceUp bool
	Version string
	Started int64
	Error   string
	Iface   string
	Mode    string
	Table   int
	Mark    uint32
}

// FindBinary locates the xray binary from DNS_UI_XRAY_BIN or trusted fixed paths
// and returns its verified path and version line. Caller-supplied overrides are ignored.
func FindBinary(_ string) (path, version string, err error) {
	type cand struct {
		path      string
		fromEnv   bool
	}
	var cands []cand
	if envBin := strings.TrimSpace(os.Getenv("DNS_UI_XRAY_BIN")); envBin != "" {
		if !filepath.IsAbs(envBin) {
			return "", "", errors.New("DNS_UI_XRAY_BIN must be an absolute path")
		}
		cands = append(cands, cand{path: envBin, fromEnv: true})
	} else {
		cands = append(cands,
			cand{path: "/usr/local/bin/xray"},
			cand{path: "/usr/bin/xray"},
			cand{path: "/opt/xray/xray"},
		)
		if exe, e := os.Executable(); e == nil {
			cands = append(cands, cand{path: filepath.Join(filepath.Dir(exe), "xray")})
		}
	}
	for _, c := range cands {
		resolved, e := filepath.EvalSymlinks(c.path)
		if e != nil {
			resolved = c.path
		}
		st, e := os.Stat(resolved)
		if e != nil || st.IsDir() || !st.Mode().IsRegular() {
			continue
		}
		mode := st.Mode().Perm()
		if mode&0o111 == 0 || mode&0o002 != 0 {
			continue
		}
		if !c.fromEnv && filepath.Base(resolved) != "xray" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, resolved, "version")
		cmd.Env = xrayEnv()
		out, verr := cmd.CombinedOutput()
		cancel()
		if verr != nil && len(out) == 0 {
			continue
		}
		line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
		if fields := strings.Fields(line); len(fields) >= 2 && strings.EqualFold(fields[0], "Xray") {
			line = "xray " + fields[1]
		}
		return resolved, line, nil
	}
	if strings.TrimSpace(os.Getenv("DNS_UI_XRAY_BIN")) != "" {
		return "", "", errors.New("xray binary configured via DNS_UI_XRAY_BIN is missing, not executable, or world-writable")
	}
	return "", "", errors.New("xray binary not found in /usr/local/bin/xray, /usr/bin/xray, or /opt/xray/xray")
}

func xrayEnv() []string {
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	for _, k := range []string{"XRAY_LOCATION_ASSET", "XRAY_LOCATION_CONFIG"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

type managedProc struct {
	nodeID    int64
	confSig   string
	cmd       *exec.Cmd
	cancel    context.CancelFunc
	done      chan struct{}
	bin       string
	version   string
	iface     string
	address   string
	table     int
	mark      uint32
	mode      string
	started   int64
	lastError string
}

// Manager supervises managed Xray-Core processes and Linux policy routing rules.
type Manager struct {
	dir string
	log *slog.Logger

	mu      sync.Mutex
	procs   map[int64]*managedProc
	routes  map[int64]routeSpec
	closing bool
}

type routeSpec struct {
	iface   string
	address string
	table   int
	mark    uint32
}

// NewManager creates an Xray TUN manager storing generated configs under dir.
func NewManager(dir string, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		dir:    dir,
		log:    log,
		procs:  map[int64]*managedProc{},
		routes: map[int64]routeSpec{},
	}
}

// Sync reconciles running Xray TUN tunnels and routing rules with nodes.
func (m *Manager) Sync(nodes []*store.Node) {
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	want := map[int64]*store.Node{}
	for _, n := range nodes {
		if n.IsXray() && n.Enabled {
			want[n.ID] = n
		}
	}

	// Stop tunnels that were disabled or deleted.
	m.mu.Lock()
	var toStop []*managedProc
	var toDelRoute []int64
	for id, p := range m.procs {
		if want[id] == nil {
			toStop = append(toStop, p)
			delete(m.procs, id)
		}
	}
	for id := range m.routes {
		if want[id] == nil {
			toDelRoute = append(toDelRoute, id)
		}
	}
	m.mu.Unlock()

	for _, p := range toStop {
		m.stopProc(p)
	}
	for _, id := range toDelRoute {
		m.mu.Lock()
		rs, ok := m.routes[id]
		if ok {
			delete(m.routes, id)
		}
		m.mu.Unlock()
		if ok {
			cleanupPolicyRoute(rs)
		}
	}

	// Start or update active tunnels.
	for _, n := range want {
		m.reconcileNode(n)
	}
}

// Restart restarts a single Xray tunnel node.
func (m *Manager) Restart(ctx context.Context, n *store.Node) error {
	if !n.IsXray() {
		return errors.New("not an xray node")
	}
	m.mu.Lock()
	p := m.procs[n.ID]
	delete(m.procs, n.ID)
	m.mu.Unlock()
	if p != nil {
		m.stopProc(p)
	}
	if !n.Enabled {
		return nil
	}
	m.reconcileNode(n)
	st := m.Status(n.ID)
	if st.Error != "" {
		return errors.New(st.Error)
	}
	return nil
}

// Status returns the live status of nodeID's Xray TUN tunnel.
func (m *Manager) Status(nodeID int64) TunnelStatus {
	m.mu.Lock()
	p := m.procs[nodeID]
	rs, hasRoute := m.routes[nodeID]
	m.mu.Unlock()

	var st TunnelStatus
	if p != nil {
		st.Mode = p.mode
		st.Iface = p.iface
		st.Table = p.table
		st.Mark = p.mark
		st.Version = p.version
		st.Started = p.started
		st.Error = p.lastError
		st.Running = p.cmd != nil && p.done != nil && !isClosed(p.done)
	} else if hasRoute {
		st.Iface = rs.iface
		st.Table = rs.table
		st.Mark = rs.mark
	}
	if st.Iface != "" {
		st.IfaceUp = ifaceExistsAndUp(st.Iface)
		if st.Mode == "external" {
			st.Running = st.IfaceUp
			if !st.IfaceUp && st.Error == "" {
				st.Error = fmt.Sprintf("TUN interface %s is not up", st.Iface)
			}
		}
	}
	return st
}

// Close stops all managed Xray processes and removes policy routing rules.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closing = true
	var procs []*managedProc
	for id, p := range m.procs {
		procs = append(procs, p)
		delete(m.procs, id)
	}
	var routes []routeSpec
	for id, rs := range m.routes {
		routes = append(routes, rs)
		delete(m.routes, id)
	}
	m.mu.Unlock()

	for _, p := range procs {
		m.stopProc(p)
	}
	for _, rs := range routes {
		cleanupPolicyRoute(rs)
	}
}

func (m *Manager) reconcileNode(n *store.Node) {
	if n.Xray == nil {
		return
	}
	xc := *n.Xray
	if err := Normalize(&xc, n.ID); err != nil {
		m.recordError(n.ID, xc, err.Error())
		return
	}
	rs := routeSpec{iface: xc.Iface, address: xc.Address, table: xc.Table, mark: xc.Mark}

	if xc.Mode == "external" {
		m.mu.Lock()
		old := m.procs[n.ID]
		if old != nil && old.cmd != nil {
			delete(m.procs, n.ID)
		}
		m.mu.Unlock()
		if old != nil && old.cmd != nil {
			m.stopProc(old)
		}
		errMsg := ""
		if !ifaceExistsAndUp(xc.Iface) {
			errMsg = fmt.Sprintf("waiting for external TUN interface %s", xc.Iface)
		} else if err := ensurePolicyRoute(rs); err != nil {
			errMsg = err.Error()
		} else {
			m.mu.Lock()
			m.routes[n.ID] = rs
			m.mu.Unlock()
		}
		m.mu.Lock()
		m.procs[n.ID] = &managedProc{
			nodeID:    n.ID,
			mode:      "external",
			iface:     xc.Iface,
			address:   xc.Address,
			table:     xc.Table,
			mark:      xc.Mark,
			started:   time.Now().Unix(),
			lastError: errMsg,
		}
		m.mu.Unlock()
		return
	}

	cfgBytes, err := BuildConfig(xc, n.ID)
	if err != nil {
		m.recordError(n.ID, xc, err.Error())
		return
	}
	bin, ver, err := FindBinary(xc.Binary)
	if err != nil {
		m.recordError(n.ID, xc, err.Error())
		return
	}
	sig := bin + "\n" + xc.Address + "\n" + fmt.Sprint(xc.Table, xc.Mark) + "\n" + string(cfgBytes)

	m.mu.Lock()
	cur := m.procs[n.ID]
	if cur != nil && cur.confSig == sig && cur.cmd != nil && cur.done != nil && !isClosed(cur.done) {
		m.mu.Unlock()
		if err := ensurePolicyRoute(rs); err != nil {
			m.mu.Lock()
			cur.lastError = err.Error()
			m.mu.Unlock()
		} else {
			m.mu.Lock()
			cur.lastError = ""
			m.routes[n.ID] = rs
			m.mu.Unlock()
		}
		return
	}
	if cur != nil {
		delete(m.procs, n.ID)
	}
	m.mu.Unlock()
	if cur != nil {
		m.stopProc(cur)
	}

	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		m.recordError(n.ID, xc, err.Error())
		return
	}
	cfgPath := filepath.Join(m.dir, fmt.Sprintf("node-%d.json", n.ID))
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		m.recordError(n.ID, xc, err.Error())
		return
	}

	pctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(pctx, bin, "run", "-c", cfgPath)
	cmd.Env = xrayEnv()
	var errBuf limitedBuf
	cmd.Stderr = &errBuf
	cmd.Stdout = &errBuf
	if err := cmd.Start(); err != nil {
		cancel()
		m.recordError(n.ID, xc, fmt.Sprintf("start xray: %v", err))
		return
	}

	done := make(chan struct{})
	proc := &managedProc{
		nodeID:  n.ID,
		confSig: sig,
		cmd:     cmd,
		cancel:  cancel,
		done:    done,
		bin:     bin,
		version: ver,
		iface:   xc.Iface,
		address: xc.Address,
		table:   xc.Table,
		mark:    xc.Mark,
		mode:    "managed",
		started: time.Now().Unix(),
	}
	go func() {
		werr := cmd.Wait()
		close(done)
		if werr != nil && pctx.Err() == nil {
			msg := strings.TrimSpace(errBuf.String())
			if msg == "" {
				msg = werr.Error()
			}
			m.log.Warn("xray process exited", "node", n.Name, "err", msg)
			m.mu.Lock()
			if cur == nil || m.procs[n.ID] == proc {
				proc.lastError = msg
			}
			m.mu.Unlock()
		}
	}()

	// Wait briefly for the TUN interface to appear before applying IP & policy route.
	var routeErr error
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if isClosed(done) {
			msg := strings.TrimSpace(errBuf.String())
			if msg == "" {
				msg = "xray exited immediately"
			}
			routeErr = errors.New(msg)
			break
		}
		if _, err := net.InterfaceByName(xc.Iface); err == nil {
			routeErr = ensurePolicyRoute(rs)
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if routeErr == nil && !ifaceExistsAndUp(xc.Iface) {
		routeErr = ensurePolicyRoute(rs)
	}
	if routeErr != nil {
		proc.lastError = routeErr.Error()
		m.log.Warn("xray tun route setup", "node", n.Name, "iface", xc.Iface, "err", routeErr)
	} else {
		m.mu.Lock()
		m.routes[n.ID] = rs
		m.mu.Unlock()
		m.log.Info("xray tunnel ready", "node", n.Name, "iface", xc.Iface, "table", xc.Table, "mark", fmt.Sprintf("0x%x", xc.Mark))
	}

	m.mu.Lock()
	m.procs[n.ID] = proc
	m.mu.Unlock()
}

func (m *Manager) recordError(nodeID int64, xc store.XrayConf, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.procs[nodeID] = &managedProc{
		nodeID:    nodeID,
		mode:      xc.Mode,
		iface:     xc.Iface,
		address:   xc.Address,
		table:     xc.Table,
		mark:      xc.Mark,
		lastError: msg,
	}
}

func (m *Manager) stopProc(p *managedProc) {
	if p == nil || p.cmd == nil {
		return
	}
	if p.cmd.Process != nil && !isClosed(p.done) {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			p.cancel()
			select {
			case <-p.done:
			case <-time.After(1 * time.Second):
			}
		}
	} else {
		p.cancel()
	}
}

func ifaceExistsAndUp(name string) bool {
	if !ifaceRe.MatchString(name) {
		return false
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil || (ifi.Flags&net.FlagUp) == 0 {
		return false
	}
	raw, err := os.ReadFile("/sys/class/net/" + name + "/tun_flags")
	if err != nil {
		return false
	}
	flags, perr := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 32)
	return perr == nil && flags&0x0001 != 0 // IFF_TUN = 0x0001
}

func ensurePolicyRoute(rs routeSpec) error {
	if _, err := exec.LookPath("ip"); err != nil {
		return errors.New("iproute2 (ip command) is required for Xray TUN routing")
	}
	if err := runIP("addr", "replace", rs.address, "dev", rs.iface); err != nil {
		return err
	}
	if err := runIP("link", "set", "dev", rs.iface, "up"); err != nil {
		return err
	}
	if err := runIP("route", "replace", "default", "dev", rs.iface, "table", fmt.Sprint(rs.table)); err != nil {
		return err
	}
	markHex := fmt.Sprintf("0x%x", rs.mark)
	pref := fmt.Sprint(10000 + rs.table)
	// Remove any stale rule for this fwmark first so duplicates never accumulate.
	for range 4 {
		if err := runIP("rule", "del", "fwmark", markHex, "table", fmt.Sprint(rs.table)); err != nil {
			break
		}
	}
	return runIP("rule", "add", "fwmark", markHex, "lookup", fmt.Sprint(rs.table), "pref", pref)
}

func cleanupPolicyRoute(rs routeSpec) {
	if _, err := exec.LookPath("ip"); err != nil {
		return
	}
	markHex := fmt.Sprintf("0x%x", rs.mark)
	for range 4 {
		if err := runIP("rule", "del", "fwmark", markHex, "table", fmt.Sprint(rs.table)); err != nil {
			break
		}
	}
	_ = runIP("route", "flush", "table", fmt.Sprint(rs.table))
}

func runIP(args ...string) error {
	cmd := exec.Command("ip", args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("ip %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

type limitedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < 4096 {
		rem := 4096 - b.buf.Len()
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
