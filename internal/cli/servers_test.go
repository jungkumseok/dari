package cli

import "testing"

func TestServerName(t *testing.T) {
	for _, tc := range []struct{ in, name, addr string }{
		{"tunnel.example.com", "tunnel.example.com", "tunnel.example.com:443"},
		{"Tunnel.Example.COM:443", "tunnel.example.com", "tunnel.example.com:443"},
		{"tunnel.example.com:8443", "tunnel.example.com:8443", "tunnel.example.com:8443"},
		{"192.0.2.1", "192.0.2.1", "192.0.2.1:443"},
		{"::1", "::1", "[::1]:443"},
		{"[::1]:8443", "[::1]:8443", "[::1]:8443"},
	} {
		name, addr, err := serverName(tc.in)
		if err != nil || name != tc.name || addr != tc.addr {
			t.Errorf("serverName(%q) = %q, %q, %v; want %q, %q", tc.in, name, addr, err, tc.name, tc.addr)
		}
	}
	for _, bad := range []string{"", ":443", "..", "..:443", ".", "a/b", "a\\b", "host:0", "host:70000", "host:https", "a b"} {
		if name, _, err := serverName(bad); err == nil {
			t.Errorf("serverName(%q) = %q, want an error", bad, name)
		}
	}
}

func TestJoinAnd(t *testing.T) {
	for in, want := range map[int]string{0: "", 1: "a", 2: "a and b", 3: "a, b and c"} {
		if got := joinAnd([]string{"a", "b", "c"}[:in]); got != want {
			t.Errorf("joinAnd of %d: %q, want %q", in, got, want)
		}
	}
}
