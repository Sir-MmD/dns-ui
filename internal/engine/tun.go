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

var tunNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// ValidTUNName reports whether name is a safe Linux network interface name for a TUN device.
func ValidTUNName(name string) bool { return tunNameRe.MatchString(name) }

// VerifyTUN ensures name refers to an up Linux TUN interface, refusing regular NICs or down links.
func VerifyTUN(name string) error {
	if !ValidTUNName(name) {
		return fmt.Errorf("invalid TUN interface name %q", name)
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil || ifi.Flags&net.FlagUp == 0 {
		return fmt.Errorf("TUN interface %q is unavailable", name)
	}
	raw, err := os.ReadFile("/sys/class/net/" + name + "/tun_flags")
	if err != nil {
		return fmt.Errorf("interface %q is not a Linux TUN device", name)
	}
	flags, parseErr := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 32)
	if parseErr != nil || flags&unix.IFF_TUN == 0 {
		return fmt.Errorf("interface %q is not a Linux TUN device", name)
	}
	return nil
}

// tunnelSocketControl binds outbound sockets to iface and sets SO_MARK so tunneled L7
// connections never silently fall back to the host's direct default route. It fails closed
// whenever iface is missing, down, or not a Linux IFF_TUN device.
func tunnelSocketControl(iface string, mark uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error {
		if err := VerifyTUN(iface); err != nil {
			return err
		}
		var sockErr error
		if err := rc.Control(func(fd uintptr) {
			if sockErr = unix.BindToDevice(int(fd), iface); sockErr != nil {
				return
			}
			if mark != 0 {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}
