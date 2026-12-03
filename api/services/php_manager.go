package services

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"hoatzingenz-protection/api/models"
)

var (
	validPHPVerRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	validPHPSizeRe = regexp.MustCompile(`^[0-9]+[KMGkmg]?$`)
	validPHPIntRe  = regexp.MustCompile(`^[0-9]+$`)
)

type PHPConfig struct {
	PHPVersion          string          `json:"php_version"`
	MemoryLimit         string          `json:"memory_limit"`
	UploadMaxFilesize   string          `json:"upload_max_filesize"`
	MaxExecutionTime    string          `json:"max_execution_time"`
	PostMaxSize         string          `json:"post_max_size"`
	DisplayErrors       bool            `json:"display_errors"`
	OPcacheEnabled      bool            `json:"opcache_enabled"`
	InstalledExtensions map[string]bool `json:"installed_extensions"`
}

func GetPHPConfig(phpVer string) PHPConfig {
	return GetSitePHPConfig("", phpVer)
}

func GetSitePHPConfig(domain, phpVer string) PHPConfig {
	if !validPHPVerRe.MatchString(phpVer) {
		phpVer = "8.3"
	}

	exts := map[string]bool{
		"curl":      false,
		"gd":        false,
		"mbstring":  false,
		"mysqli":    false,
		"pdo_mysql": false,
		"opcache":   false,
		"redis":     false,
		"xml":       false,
		"zip":       false,
		"intl":      false,
		"imagick":   false,
	}

	phpBin, err := exec.LookPath("php" + phpVer)
	if err != nil {
		phpBin, err = exec.LookPath("php")
	}

	cfg := PHPConfig{
		PHPVersion:          phpVer,
		MemoryLimit:         "256M",
		UploadMaxFilesize:   "64M",
		MaxExecutionTime:    "300",
		PostMaxSize:         "64M",
		DisplayErrors:       false,
		OPcacheEnabled:      false,
		InstalledExtensions: exts,
	}

	if err == nil {
		if out, err := exec.Command(phpBin, "-m").Output(); err == nil {
			modStr := strings.ToLower(string(out))
			for k := range exts {
				if strings.Contains(modStr, k) {
					exts[k] = true
				}
			}
			cfg.OPcacheEnabled = exts["opcache"]
		}
		if out, err := exec.Command(phpBin, "-r", `echo ini_get("memory_limit")."|".ini_get("upload_max_filesize")."|".ini_get("max_execution_time")."|".ini_get("post_max_size")."|".ini_get("display_errors");`).Output(); err == nil {
			parts := strings.Split(strings.TrimSpace(string(out)), "|")
			if len(parts) == 5 {
				if parts[0] != "" {
					cfg.MemoryLimit = parts[0]
				}
				if parts[1] != "" {
					cfg.UploadMaxFilesize = parts[1]
				}
				if parts[2] != "" {
					cfg.MaxExecutionTime = parts[2]
				}
				if parts[3] != "" {
					cfg.PostMaxSize = parts[3]
				}
				cfg.DisplayErrors = parts[4] == "1" || strings.EqualFold(parts[4], "on")
			}
		}
	}

	// Override with site-specific FPM pool config if it exists
	if ValidDomain(domain) {
		fpmPath := filepath.Join(fmt.Sprintf("/etc/php/%s/fpm/pool.d", phpVer), domain+".conf")
		if data, err := os.ReadFile(fpmPath); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				kv := strings.SplitN(line, "=", 2)
				if len(kv) != 2 {
					continue
				}
				k := strings.TrimSpace(kv[0])
				v := strings.TrimSpace(kv[1])
				switch k {
				case "php_admin_value[memory_limit]":
					cfg.MemoryLimit = v
				case "php_admin_value[upload_max_filesize]":
					cfg.UploadMaxFilesize = v
				case "php_admin_value[max_execution_time]":
					cfg.MaxExecutionTime = v
				case "php_admin_value[post_max_size]":
					cfg.PostMaxSize = v
				case "php_flag[display_errors]":
					cfg.DisplayErrors = strings.EqualFold(v, "on") || v == "1"
				case "php_admin_value[opcache.enable]":
					cfg.OPcacheEnabled = v == "1" || strings.EqualFold(v, "on")
				}
			}
		}
	}

	return cfg
}

func SavePHPConfig(site models.Website, cfg PHPConfig) error {
	if !ValidDomain(site.DomainName) {
		return fmt.Errorf("invalid domain name: %q", site.DomainName)
	}
	phpVer := cfg.PHPVersion
	if phpVer == "" {
		phpVer = site.PHPVersion
	}
	if !validPHPVerRe.MatchString(phpVer) {
		return fmt.Errorf("invalid PHP version: %q", phpVer)
	}
	if cfg.MemoryLimit != "" && !validPHPSizeRe.MatchString(cfg.MemoryLimit) {
		return fmt.Errorf("invalid memory_limit value: %q", cfg.MemoryLimit)
	}
	if cfg.UploadMaxFilesize != "" && !validPHPSizeRe.MatchString(cfg.UploadMaxFilesize) {
		return fmt.Errorf("invalid upload_max_filesize value: %q", cfg.UploadMaxFilesize)
	}
	if cfg.PostMaxSize != "" && !validPHPSizeRe.MatchString(cfg.PostMaxSize) {
		return fmt.Errorf("invalid post_max_size value: %q", cfg.PostMaxSize)
	}
	if cfg.MaxExecutionTime != "" && !validPHPIntRe.MatchString(cfg.MaxExecutionTime) {
		return fmt.Errorf("invalid max_execution_time value: %q", cfg.MaxExecutionTime)
	}

	fpmDir := fmt.Sprintf("/etc/php/%s/fpm/pool.d", phpVer)
	if _, err := os.Stat(fpmDir); os.IsNotExist(err) {
		return fmt.Errorf("PHP-FPM %s pool directory not found at %s (install php%s-fpm)", phpVer, fpmDir, phpVer)
	}

	fpmPath := filepath.Join(fpmDir, site.DomainName+".conf")

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s]\n", site.DomainName))
	sb.WriteString("user = www-data\n")
	sb.WriteString("group = www-data\n")
	sb.WriteString(fmt.Sprintf("listen = /run/php/php%s-fpm-%s.sock\n", phpVer, site.DomainName))
	sb.WriteString("listen.owner = www-data\n")
	sb.WriteString("listen.group = www-data\n")
	sb.WriteString("listen.mode = 0660\n")
	sb.WriteString("pm = dynamic\n")
	sb.WriteString("pm.max_children = 20\n")
	sb.WriteString("pm.start_servers = 2\n")
	sb.WriteString("pm.min_spare_servers = 1\n")
	sb.WriteString("pm.max_spare_servers = 3\n\n")

	if cfg.MemoryLimit != "" {
		sb.WriteString(fmt.Sprintf("php_admin_value[memory_limit] = %s\n", cfg.MemoryLimit))
	}
	if cfg.UploadMaxFilesize != "" {
		sb.WriteString(fmt.Sprintf("php_admin_value[upload_max_filesize] = %s\n", cfg.UploadMaxFilesize))
	}
	if cfg.MaxExecutionTime != "" {
		sb.WriteString(fmt.Sprintf("php_admin_value[max_execution_time] = %s\n", cfg.MaxExecutionTime))
	}
	if cfg.PostMaxSize != "" {
		sb.WriteString(fmt.Sprintf("php_admin_value[post_max_size] = %s\n", cfg.PostMaxSize))
	}
	if cfg.DisplayErrors {
		sb.WriteString("php_flag[display_errors] = on\n")
	} else {
		sb.WriteString("php_flag[display_errors] = off\n")
	}
	if cfg.OPcacheEnabled {
		sb.WriteString("php_admin_value[opcache.enable] = 1\n")
	} else {
		sb.WriteString("php_admin_value[opcache.enable] = 0\n")
	}

	if err := os.WriteFile(fpmPath, []byte(sb.String()), 0644); err != nil {
		return fmt.Errorf("failed to write PHP-FPM pool config: %w", err)
	}
	if out, err := exec.Command("systemctl", "reload", "php"+phpVer+"-fpm").CombinedOutput(); err != nil {
		return fmt.Errorf("failed to reload php%s-fpm: %v (%s)", phpVer, err, strings.TrimSpace(string(out)))
	}
	return nil
}
