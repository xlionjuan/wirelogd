package main

import (
	"os"
	"strings"
	"testing"
)

// TestRefuseNetlinkDebug pins the fail-closed startup check for the
// netlink package's debug switch: with NLDEBUG set, the netlink
// package would write raw kernel responses — which can carry WireGuard
// key material — straight to stderr, before the snapshot projection
// can exclude them, so the daemon must refuse to start with an error
// that names the variable and the documentation; with the variable
// unset, startup proceeds normally (docs/audit-events.md, "NLDEBUG").
func TestRefuseNetlinkDebug(t *testing.T) {
	t.Run("set fails closed", func(t *testing.T) {
		for _, value := range []string{"1", "con=f", " ", "0"} {
			err := refuseNetlinkDebug(func(key string) string {
				if key == netlinkDebugEnv {
					return value
				}
				return ""
			})
			if err == nil {
				t.Fatalf("NLDEBUG=%q: startup check passed, want a refusal", value)
			}
			if !strings.Contains(err.Error(), netlinkDebugEnv) {
				t.Errorf("refusal %q does not name %s", err, netlinkDebugEnv)
			}
			if !strings.Contains(err.Error(), "docs/audit-events.md") {
				t.Errorf("refusal %q does not point at the documentation", err)
			}
		}
	})

	t.Run("unset starts", func(t *testing.T) {
		t.Setenv(netlinkDebugEnv, "")
		if err := refuseNetlinkDebug(os.Getenv); err != nil {
			t.Errorf("refuseNetlinkDebug with %s unset: %v, want nil", netlinkDebugEnv, err)
		}
	})
}
