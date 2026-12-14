package cli

import (
	"strings"
	"testing"
)

func TestCheckListen(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:8443":  true,
		"127.0.0.5:8444":  true,
		"[::1]:8443":      true,
		"0.0.0.0:8443":    false,
		":8443":           false,
		"192.0.2.1:8443":  false,
		"[::]:8443":       false,
		"localhost:8443":  false, // Nginx's map needs an IP address
		"127.0.0.1":       false,
		"127.0.0.1:0":     false,
		"127.0.0.1:70000": false,
		"127.0.0.1:https": false,
		"":                false,
	} {
		if err := checkListen(addr); (err == nil) != ok {
			t.Errorf("checkListen(%q) = %v", addr, err)
		}
	}
}

// The printed config sends dari's names to its listener, and moves existing
// sites to another port than dari's.
func TestNginxConfigPorts(t *testing.T) {
	for dari, existing := range map[string]string{
		"127.0.0.1:8443": "127.0.0.1:9443",
		"127.0.0.1:8444": "127.0.0.1:9443",
		"127.0.0.1:9443": "127.0.0.1:9444",
	} {
		c := nginxConfig(nginxParams{Domain: "tunnel.example.com", Dari: dari})
		for _, want := range []string{
			"~(^|\\.)tunnel\\.example\\.com$  " + dari + ";  # dari",
			"default  " + existing + ";  # existing sites",
			"listen " + existing + " ssl proxy_protocol;",
		} {
			if !strings.Contains(c, want) {
				t.Errorf("with dari on %s, the config lacks %q:\n%s", dari, want, c)
			}
		}
	}
}
