package services

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"

	"hoatzingenz-protection/api/models"
)

// IsValidIPOrCIDR checks that s is strictly a valid IPv4/IPv6 address or CIDR block.
func IsValidIPOrCIDR(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func GenerateWAFNginxSnippet(cfg models.SiteSecurityConfig) string {
	var sb strings.Builder
	sb.WriteString("\n    # HoatzinGenz Protection WAF & Hardening Rules\n")

	if cfg.BlockSQLi {
		sb.WriteString(`    # Block SQL Injection Patterns
    if ($query_string ~* "(eval\(|select.*from|insert.*into|union.*select|concat\(|drop.*table|benchmark\(|sleep\()") {
        return 403;
    }
`)
	}

	if cfg.BlockXSS {
		sb.WriteString(`    # Block Cross-Site Scripting (XSS) Patterns
    if ($query_string ~* "(<script|javascript:|onerror=|onload=|eval\()") {
        return 403;
    }
`)
	}

	if cfg.HotlinkProtection {
		sb.WriteString(`    # Hotlink Protection
    location ~* \.(jpg|jpeg|png|gif|webp|svg|ico)$ {
        valid_referers none blocked server_names ~\.google\. ~\.bing\.;
        if ($invalid_referer) {
            return 403;
        }
    }
`)
	}

	if len(cfg.BlockedIPs) > 0 {
		sb.WriteString("\n    # Blacklisted IP Addresses\n")
		for _, ip := range cfg.BlockedIPs {
			ip = strings.TrimSpace(ip)
			if IsValidIPOrCIDR(ip) {
				sb.WriteString(fmt.Sprintf("    deny %s;\n", ip))
			}
		}
	}

	if len(cfg.AllowedIPs) > 0 {
		sb.WriteString("\n    # Whitelisted IP Addresses\n")
		for _, ip := range cfg.AllowedIPs {
			ip = strings.TrimSpace(ip)
			if IsValidIPOrCIDR(ip) {
				sb.WriteString(fmt.Sprintf("    allow %s;\n", ip))
			}
		}
	}

	return sb.String()
}

func BanIPOnHost(ip string) error {
	ip = strings.TrimSpace(ip)
	if !IsValidIPOrCIDR(ip) {
		return fmt.Errorf("invalid IP address or CIDR: %q", ip)
	}
	// Never allow banning loopback
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsLoopback() {
		return fmt.Errorf("refusing to ban loopback address %s", ip)
	}

	var errs []string

	if fail2banClient, err := exec.LookPath("fail2ban-client"); err == nil {
		if out, err := exec.Command(fail2banClient, "set", "hoatzin-nginx-sqli", "banip", ip).CombinedOutput(); err == nil {
			log.Printf("[SECURITY] Fail2Ban banned IP %s: %s", ip, strings.TrimSpace(string(out)))
			return nil
		}
		if out, err := exec.Command(fail2banClient, "set", "sshd", "banip", ip).CombinedOutput(); err == nil {
			log.Printf("[SECURITY] Fail2Ban (sshd) banned IP %s: %s", ip, strings.TrimSpace(string(out)))
			return nil
		} else {
			errs = append(errs, fmt.Sprintf("fail2ban: %v", err))
		}
	}

	if ufwPath, err := exec.LookPath("ufw"); err == nil {
		if out, err := exec.Command(ufwPath, "insert", "1", "deny", "from", ip).CombinedOutput(); err == nil {
			log.Printf("[SECURITY] UFW banned IP %s: %s", ip, strings.TrimSpace(string(out)))
			return nil
		} else {
			errs = append(errs, fmt.Sprintf("ufw: %v (%s)", err, strings.TrimSpace(string(out))))
		}
	}

	if iptablesPath, err := exec.LookPath("iptables"); err == nil {
		if out, err := exec.Command(iptablesPath, "-I", "INPUT", "1", "-s", ip, "-j", "DROP").CombinedOutput(); err == nil {
			log.Printf("[SECURITY] IPTables banned IP %s", ip)
			return nil
		} else {
			errs = append(errs, fmt.Sprintf("iptables: %v (%s)", err, strings.TrimSpace(string(out))))
		}
	}

	if len(errs) == 0 {
		return fmt.Errorf("no host firewall tool available (install ufw, fail2ban, or iptables and run as root)")
	}
	return fmt.Errorf("failed to ban IP %s on host firewall: %s", ip, strings.Join(errs, "; "))
}

func UnbanIPOnHost(ip string) error {
	ip = strings.TrimSpace(ip)
	if !IsValidIPOrCIDR(ip) {
		return fmt.Errorf("invalid IP address or CIDR: %q", ip)
	}

	if fail2banClient, err := exec.LookPath("fail2ban-client"); err == nil {
		_ = exec.Command(fail2banClient, "set", "hoatzin-nginx-sqli", "unbanip", ip).Run()
		_ = exec.Command(fail2banClient, "set", "nginx-http-auth", "unbanip", ip).Run()
		_ = exec.Command(fail2banClient, "set", "sshd", "unbanip", ip).Run()
	}

	if ufwPath, err := exec.LookPath("ufw"); err == nil {
		_ = exec.Command(ufwPath, "delete", "deny", "from", ip).Run()
	}

	if iptablesPath, err := exec.LookPath("iptables"); err == nil {
		_ = exec.Command(iptablesPath, "-D", "INPUT", "-s", ip, "-j", "DROP").Run()
	}

	return nil
}

func SyncFail2BanJails() error {
	jailDir := "/etc/fail2ban/jail.d"
	if _, err := os.Stat(jailDir); os.IsNotExist(err) {
		return nil
	}

	jailPath := "/etc/fail2ban/jail.d/hoatzin.conf"
	content := `[hoatzin-nginx-sqli]
enabled  = true
port     = http,https
filter   = nginx-http-auth
logpath  = /var/log/nginx/*error.log
maxretry = 5
findtime = 600
bantime  = 3600
`
	if err := os.WriteFile(jailPath, []byte(content), 0644); err != nil {
		return err
	}
	if fail2banClient, err := exec.LookPath("fail2ban-client"); err == nil {
		if out, err := exec.Command(fail2banClient, "reload").CombinedOutput(); err != nil {
			return fmt.Errorf("fail2ban reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
