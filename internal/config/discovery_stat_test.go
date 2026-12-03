package config

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestDiscoveryStatErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		warn bool
	}{
		{"success", nil, false},
		{"missing", fmt.Errorf("wrapped: %w", os.ErrNotExist), false},
		{"parent is file", fmt.Errorf("wrapped: %w", syscall.ENOTDIR), false},
		{"permission denied", fmt.Errorf("wrapped: %w", os.ErrPermission), true},
		{"other error", fmt.Errorf("I/O error"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := discoveryStatFailed(tc.err); got != tc.warn {
				t.Fatalf("discoveryStatFailed(%v) = %v, want %v", tc.err, got, tc.warn)
			}
		})
	}
}
