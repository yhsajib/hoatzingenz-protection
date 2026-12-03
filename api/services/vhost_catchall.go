package services

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const catchAllConfName = "00-hz-catchall.conf"

var defaultServerRe = regexp.MustCompile(`listen\s+(?:\[::\]:)?(80|443)\b[^;]*\bdefault_server`)

// existingDefaultServers reports which ports (80/443) already have a default_server
// declared by a file other than our own catch-all.
func (v *VHostAutomationEngine) existingDefaultServers() map[string]bool {
	found := map[string]bool{}
	dirs := []string{v.NginxEnabledDir, "/etc/nginx/conf.d"}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Name() == catchAllConfName {
				continue
			}
			data, err := os.ReadFile(filepath.Join(d, e.Name()))
			if err != nil {
				continue
			}
			for _, m := range defaultServerRe.FindAllStringSubmatch(string(data), -1) {
				found[m[1]] = true
			}
		}
	}
	return found
}

// EnsureDefaultCatchAll installs a catch-all default_server so a hostname that has no vhost
// (or HTTPS before its certificate exists) never falls through to the panel's server block.
func (v *VHostAutomationEngine) EnsureDefaultCatchAll() {
	if v.DryRun {
		return
	}

	// Ubuntu's stock "default" site also claims default_server; drop its symlink only.
	stock := filepath.Join(v.NginxEnabledDir, "default")
	if fi, err := os.Lstat(stock); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(stock)
		log.Printf("[INFO] Disabled stock nginx 'default' site in favour of panel catch-all")
	}

	existing := v.existingDefaultServers()
	var sb strings.Builder
	sb.WriteString("# Managed by HoatzinGenz: unknown hosts never reach the panel or other sites\n")
	if !existing["80"] {
		sb.WriteString("server {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    server_name _;\n    return 444;\n}\n")
	}
	if !existing["443"] {
		crt, key := "/etc/nginx/ssl/hz-catchall.crt", "/etc/nginx/ssl/hz-catchall.key"
		if _, err := os.Stat(crt); err != nil {
			_ = os.MkdirAll("/etc/nginx/ssl", 0755)
			_ = exec.Command("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650",
				"-subj", "/CN=hz-catchall", "-keyout", key, "-out", crt).Run()
			_ = os.Chmod(key, 0600)
		}
		if _, err := os.Stat(crt); err == nil {
			sb.WriteString("server {\n    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n    server_name _;\n    ssl_certificate " + crt + ";\n    ssl_certificate_key " + key + ";\n    return 444;\n}\n")
		}
	}
	if !strings.Contains(sb.String(), "server {") {
		return
	}

	availPath := filepath.Join(v.NginxAvailableDir, catchAllConfName)
	enabledPath := filepath.Join(v.NginxEnabledDir, catchAllConfName)
	if old, err := os.ReadFile(availPath); err == nil && string(old) == sb.String() {
		if _, err := os.Lstat(enabledPath); err == nil {
			return
		}
	}
	if err := os.WriteFile(availPath, []byte(sb.String()), 0644); err != nil {
		log.Printf("[WARN] Cannot write nginx catch-all: %v", err)
		return
	}
	_ = os.Remove(enabledPath)
	if err := os.Symlink(availPath, enabledPath); err != nil {
		log.Printf("[WARN] Cannot enable nginx catch-all: %v", err)
		return
	}
	if err := exec.Command("nginx", "-t").Run(); err != nil {
		log.Printf("[WARN] nginx -t failed with catch-all; reverting it: %v", err)
		_ = os.Remove(enabledPath)
		return
	}
	_ = exec.Command("systemctl", "reload", "nginx").Run()
	log.Printf("[INFO] Installed nginx catch-all default_server (%s)", availPath)
}
