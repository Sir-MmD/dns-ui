package xray

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	// RouteTable is the Linux policy routing table used exclusively for DNS-UI Layer 4 flows
	// marked with XrayMark (0x0d5f0000/0xffff0000). Must not be 253/254/255 (default/main/local).
	RouteTable = 250
	// XrayMark matches engine/l4.go's markXray.
	XrayMark = "0x0d5f0000/0xffff0000"
	// RulePref is the ip rule priority for Xray-marked Layer 4 packets.
	RulePref = "1000"
)

// SetupTUNRoute brings up the Xray TUN interface with its address and attaches Linux policy
// routing so ONLY packets explicitly marked with XrayMark by dns-ui's nftables rules enter the
// TUN device. Host SSH, panel, DNS and direct traffic are never affected.
func SetupTUNRoute(tunName, tunAddr string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if tunName == "" {
		tunName = "xray0"
	}
	if tunAddr == "" {
		tunAddr = "172.19.0.1/30"
	}
	// Wait briefly for Xray to create the TUN device.
	var found bool
	for i := 0; i < 30; i++ {
		if _, err := net.InterfaceByName(tunName); err == nil {
			found = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !found {
		return fmt.Errorf("TUN interface %s did not appear (check /dev/net/tun and CAP_NET_ADMIN)", tunName)
	}
	if out, err := exec.Command("ip", "addr", "replace", tunAddr, "dev", tunName).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace %s dev %s: %s", tunAddr, tunName, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "link", "set", "dev", tunName, "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set %s up: %s", tunName, strings.TrimSpace(string(out)))
	}
	// Route table 254 sends marked L4 flows into the TUN device.
	if out, err := exec.Command("ip", "route", "replace", "default", "dev", tunName, "table", fmt.Sprint(RouteTable)).CombinedOutput(); err != nil {
		return fmt.Errorf("ip route replace table %d: %s", RouteTable, strings.TrimSpace(string(out)))
	}
	// Remove any previous copy of the rule before adding it.
	_ = exec.Command("ip", "rule", "del", "fwmark", XrayMark, "lookup", fmt.Sprint(RouteTable)).Run()
	if out, err := exec.Command("ip", "rule", "add", "fwmark", XrayMark, "lookup", fmt.Sprint(RouteTable), "pref", RulePref).CombinedOutput(); err != nil {
		return fmt.Errorf("ip rule add: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// CleanupTUNRoute removes the policy routing rule and table entries created by SetupTUNRoute.
func CleanupTUNRoute(tunName string) {
	if runtime.GOOS != "linux" {
		return
	}
	_ = exec.Command("ip", "rule", "del", "fwmark", XrayMark, "lookup", fmt.Sprint(RouteTable)).Run()
	_ = exec.Command("ip", "route", "flush", "table", fmt.Sprint(RouteTable)).Run()
	if tunName != "" {
		_ = exec.Command("ip", "link", "set", "dev", tunName, "down").Run()
	}
}

// IsTUNUp reports whether the TUN interface currently exists, is a TUN device (on Linux), and is UP.
func IsTUNUp(tunName string) bool {
	if tunName == "" {
		return false
	}
	ifi, err := net.InterfaceByName(tunName)
	if err != nil || ifi.Flags&net.FlagUp == 0 {
		return false
	}
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/sys/class/net/" + tunName + "/tun_flags"); err != nil {
			return false
		}
	}
	return true
}
