package services

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"

	"hoatzingenz-protection/api/models"
)

func ConfigureFastCGICache(site models.Website, enabled bool) error {
	if !ValidDomain(site.DomainName) {
		return fmt.Errorf("invalid domain name: %q", site.DomainName)
	}
	cacheDir := filepath.Join("/var/cache/nginx", site.DomainName)
	if enabled {
		if err := os.MkdirAll(cacheDir, 0755); err != nil {
			return fmt.Errorf("failed to create cache dir: %w", err)
		}
		_ = exec.Command("chown", "-R", "www-data:www-data", cacheDir).Run()
	} else {
		_ = os.RemoveAll(cacheDir)
	}

	log.Printf("[CACHE] Configured FastCGI page caching for %s (Enabled: %v)", site.DomainName, enabled)
	return nil
}

func PurgeFastCGICache(domain string) error {
	if !ValidDomain(domain) {
		return fmt.Errorf("invalid domain name: %q", domain)
	}
	cacheDir := filepath.Join("/var/cache/nginx", domain)
	if _, err := os.Stat(cacheDir); err == nil {
		if err := os.RemoveAll(cacheDir); err != nil {
			return fmt.Errorf("failed to purge cache dir: %w", err)
		}
		_ = os.MkdirAll(cacheDir, 0755)
		_ = exec.Command("chown", "-R", "www-data:www-data", cacheDir).Run()
	}
	log.Printf("[CACHE] Purged FastCGI cache for domain %s", domain)
	return nil
}
