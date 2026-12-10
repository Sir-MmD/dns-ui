package engine

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Use the high 16 bits of the packet mark to select the host's Xray policy route.
const xrayMark = 0x0d5f0000

var tunName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func ValidXrayTUN(name string) bool { return tunName.MatchString(name) }

// XrayTUNError checks for a native Linux TUN device. It can disappear and come
// back when Xray restarts, so its status is checked independently of saves.
func XrayTUNError(name string) error {
	if !ValidXrayTUN(name) {
		return fmt.Errorf("invalid Xray TUN interface name %q", name)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("Xray TUN interface %q is unavailable", name)
	}
	raw, err := os.ReadFile("/sys/class/net/" + name + "/tun_flags")
	flags, parseErr := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 32)
	if err != nil || parseErr != nil || flags&unix.IFF_TUN == 0 {
		return fmt.Errorf("interface %q is not a Linux TUN device", name)
	}
	return nil
}

func xraySocket(name string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, conn syscall.RawConn) error {
		if err := XrayTUNError(name); err != nil {
			return err
		}
		var sockErr error
		err := conn.Control(func(fd uintptr) {
			// Bind as well as marking the socket. If the policy route is lost,
			// the socket cannot fall back to the main interface.
			if sockErr = unix.BindToDevice(int(fd), name); sockErr == nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, xrayMark)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}
