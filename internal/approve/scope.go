// Scope enforcement for network hosts/CIDRs and saved Wi-Fi BSSIDs.

package approve

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// Scope and safety refusal errors.
var (
	ErrOutOfScope          = errors.New("target is outside the scan's saved scope")
	ErrDestructiveDisabled = errors.New("destructive actions are disabled (start with --allow-destructive to permit gated destructive steps)")
	ErrApplyDisabled       = errors.New("remediation apply is disabled (start with --allow-apply or --allow-destructive to permit gated apply)")
	ErrReadOnly            = errors.New("server is running in read-only mode")
	ErrRFUnsupportedOS     = errors.New("RF actions require a real BSSID and are only supported on Linux")
	ErrRFProtected         = errors.New("access point requires PMF (802.11w) so deauth is protected; nothing to prove")
	ErrApprovalMismatch    = errors.New("approval does not match this action, scan, or target")
	ErrApprovalNotApproved = errors.New("approval is not in approved state")
)

// CheckHostScope verifies that rawTarget (an IP, hostname, or host:port)
// belongs to the saved scan's Targets or discovered Hosts.
func CheckHostScope(run store.Run, rawTarget string) error {
	host := extractHost(rawTarget)
	if host == "" {
		return fmt.Errorf("%w: empty target", ErrOutOfScope)
	}
	lowerHost := strings.ToLower(host)

	// 1. Check saved discovered hosts (exact IP or hostname match) and saved Wi-Fi AP keys.
	if run.Report != nil {
		for _, h := range run.Report.Hosts {
			if strings.EqualFold(h.Address, host) {
				return nil
			}
			for _, hn := range h.Hostnames {
				if strings.EqualFold(hn, host) {
					return nil
				}
			}
		}
		for _, ap := range run.Report.AccessPoints {
			if strings.EqualFold(ap.Key(), host) || (ap.BSSID != "" && strings.EqualFold(ap.BSSID, host)) {
				return nil
			}
		}
	}

	// 2. Check run.Targets specs (single IP, CIDR, IPv4 range, or hostname).
	addr, isIP := parseAddr(host)
	for _, spec := range run.Targets {
		if targetSpecMatches(spec, lowerHost, addr, isIP) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q is not covered by scan %d targets %v", ErrOutOfScope, rawTarget, run.ID, run.Targets)
}

// CheckRFScope verifies that bssid is present in a saved Wi-Fi scan's
// access_points, that the host OS supports RF operations (Linux only), and
// that the AP is not protected by required PMF (802.11w).
func CheckRFScope(run store.Run, bssid, platform string) (model.AccessPoint, error) {
	if !strings.EqualFold(platform, "linux") {
		return model.AccessPoint{}, fmt.Errorf("%w (current OS: %s)", ErrRFUnsupportedOS, platform)
	}
	clean := strings.TrimSpace(bssid)
	if clean == "" {
		return model.AccessPoint{}, fmt.Errorf("%w: RF action requires a non-empty BSSID from a saved Wi-Fi scan", ErrOutOfScope)
	}
	if run.Report == nil || len(run.Report.AccessPoints) == 0 {
		return model.AccessPoint{}, fmt.Errorf("%w: scan %d has no saved Wi-Fi access points", ErrOutOfScope, run.ID)
	}
	for _, ap := range run.Report.AccessPoints {
		if ap.BSSID != "" && strings.EqualFold(ap.BSSID, clean) {
			if ap.PMF == model.PMFRequired || ap.Deauth() == "protected" {
				return ap, fmt.Errorf("%w (BSSID %s, SSID %q)", ErrRFProtected, ap.BSSID, ap.SSID)
			}
			return ap, nil
		}
	}
	return model.AccessPoint{}, fmt.Errorf("%w: BSSID %q was not in saved Wi-Fi scan %d", ErrOutOfScope, clean, run.ID)
}

func extractHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Preserve Wi-Fi keys like "ssid:MyNet (5 GHz)" or MAC/BSSIDs with multiple colons.
	if strings.HasPrefix(strings.ToLower(s), "ssid:") {
		return s
	}
	if strings.Count(s, ":") == 5 && len(s) == 17 {
		return s // MAC / BSSID
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.TrimSpace(h)
	}
	return strings.Trim(s, "[]")
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func targetSpecMatches(spec, lowerHost string, addr netip.Addr, isIP bool) bool {
	s := strings.TrimSpace(spec)
	if s == "" {
		return false
	}
	if strings.EqualFold(s, lowerHost) {
		return true
	}
	if !isIP {
		return false
	}
	if sa, err := netip.ParseAddr(s); err == nil {
		return sa.Unmap() == addr
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Contains(addr)
	}
	if dash := strings.LastIndex(s, "-"); dash > 0 && addr.Is4() {
		start, err := netip.ParseAddr(s[:dash])
		if err != nil || !start.Is4() {
			return false
		}
		end, err := strconv.Atoi(s[dash+1:])
		if err != nil {
			return false
		}
		sb := start.As4()
		ab := addr.As4()
		return sb[0] == ab[0] && sb[1] == ab[1] && sb[2] == ab[2] && int(ab[3]) >= int(sb[3]) && int(ab[3]) <= end
	}
	return false
}
