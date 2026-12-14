package cli

import (
	"fmt"
	"strings"
)

// nginxParams fills in the Nginx config that setup prints. Tests use other
// ports; setup uses the defaults.
type nginxParams struct {
	Domain   string
	Dari     string // dari's HTTPS listener, such as 127.0.0.1:8443
	Existing string // where existing HTTPS sites listen; default 127.0.0.1:9443
	HTTPS    string // Nginx's public HTTPS port; default 443
	HTTP     string // Nginx's public HTTP port; default 80
}

// nginxConfig returns the config to add to Nginx, in three parts: the stream
// block that sorts port 443 by name, the change to existing sites, and the
// port 80 server for dari's names.
func nginxConfig(p nginxParams) string {
	if p.Existing == "" {
		p.Existing = nginxExisting
		if p.Dari == nginxExisting { // with --listen 127.0.0.1:9443
			p.Existing = "127.0.0.1:9444"
		}
	}
	p.HTTPS = cmp(p.HTTPS, "443")
	p.HTTP = cmp(p.HTTP, "80")
	re := strings.ReplaceAll(p.Domain, ".", `\.`)
	return fmt.Sprintf(`# 1. Top level of nginx.conf, beside the http block. Needs the stream module
#    (package libnginx-mod-stream on Debian and Ubuntu).
stream {
    map $ssl_preread_server_name $backend {
        ~(^|\.)%[1]s$  %[2]s;  # dari
        default  %[3]s;  # existing sites
    }
    server {
        listen %[4]s;
        listen [::]:%[4]s;
        ssl_preread on;
        proxy_protocol on;
        proxy_timeout 1h;
        proxy_pass $backend;
    }
}

# 2. In every existing HTTPS site, replace "listen 443 ssl;" with:
listen %[3]s ssl proxy_protocol;
set_real_ip_from 127.0.0.1;
real_ip_header proxy_protocol;

# 3. Port 80: send dari's names to HTTPS. In the http block:
server {
    listen %[5]s;
    listen [::]:%[5]s;
    server_name %[6]s *.%[6]s;
    return 301 https://$host$request_uri;
}

All existing HTTPS sites must move in the same change, because only one
program can listen on port 443 of an address. Then check and reload Nginx:
  sudo nginx -t && sudo systemctl reload nginx

proxy_timeout closes connections that are silent for an hour: a visitor's
WebSocket or passthrough connection needs some traffic at least that often.
Restarting Nginx drops every tunnel for a few seconds; clients reconnect by
themselves.
`, re, p.Dari, p.Existing, p.HTTPS, p.HTTP, p.Domain)
}
