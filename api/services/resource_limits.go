package services

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"hoatzingenz-protection/api/models"
)

var (
	validMemLimitRe = regexp.MustCompile(`^[0-9]+[KMG]$`)
	validCPUQuotaRe = regexp.MustCompile(`^[0-9]+%$`)
)

type ResourceLimits struct {
	DomainName string  `json:"domain_name"`
	MemoryMax  string  `json:"memory_max"`
	CPUQuota   string  `json:"cpu_quota"`
	DiskQuota  string  `json:"disk_quota"`
	UsedDiskMB float64 `json:"used_disk_mb"`
}

func siteLimitDropInPath(domain string) string {
	unitName := "hz-site-" + nonAlnumRe.ReplaceAllString(domain, "-") + ".service"
	return filepath.Join("/etc/systemd/system", unitName+".d", "limits.conf")
}

func GetSiteResourceLimits(domain string) ResourceLimits {
	limits := ResourceLimits{
		DomainName: domain,
		MemoryMax:  "Unlimited",
		CPUQuota:   "Unlimited",
		DiskQuota:  "Unlimited",
		UsedDiskMB: 0,
	}
	if !ValidDomain(domain) {
		return limits
	}

	docRoot := SiteRootDir(domain)
	if out, err := exec.Command("du", "-sm", docRoot).Output(); err == nil {
		parts := strings.Fields(string(out))
		if len(parts) > 0 {
			if val, err := strconv.ParseFloat(parts[0], 64); err == nil {
				limits.UsedDiskMB = val
			}
		}
	}

	if data, err := os.ReadFile(siteLimitDropInPath(domain)); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
			if len(kv) != 2 {
				continue
			}
			switch strings.TrimSpace(kv[0]) {
			case "MemoryMax":
				limits.MemoryMax = strings.TrimSpace(kv[1])
			case "CPUQuota":
				limits.CPUQuota = strings.TrimSpace(kv[1])
			}
		}
	}

	return limits
}

func SaveSiteResourceLimits(site models.Website, limits ResourceLimits) error {
	if !ValidDomain(site.DomainName) {
		return fmt.Errorf("invalid domain name")
	}
	mem := strings.TrimSpace(limits.MemoryMax)
	cpu := strings.TrimSpace(limits.CPUQuota)
	if mem != "" && mem != "Unlimited" && !validMemLimitRe.MatchString(mem) {
		return fmt.Errorf("invalid MemoryMax format (expected e.g. 512M or 2G)")
	}
	if cpu != "" && cpu != "Unlimited" && !validCPUQuotaRe.MatchString(cpu) {
		return fmt.Errorf("invalid CPUQuota format (expected e.g. 100%% or 200%%)")
	}

	dropInPath := siteLimitDropInPath(site.DomainName)
	dropInDir := filepath.Dir(dropInPath)
	if err := os.MkdirAll(dropInDir, 0755); err != nil {
		return fmt.Errorf("failed to create systemd drop-in directory: %w", err)
	}

	var sb strings.Builder
	sb.WriteString("[Service]\n")
	if mem != "" && mem != "Unlimited" {
		sb.WriteString(fmt.Sprintf("MemoryMax=%s\n", mem))
	}
	if cpu != "" && cpu != "Unlimited" {
		sb.WriteString(fmt.Sprintf("CPUQuota=%s\n", cpu))
	}

	if err := os.WriteFile(dropInPath, []byte(sb.String()), 0644); err != nil {
		return fmt.Errorf("failed to write systemd resource limit drop-in: %w", err)
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	log.Printf("[RESOURCE LIMITS] Updated systemd cgroup drop-in for %s (RAM: %s, CPU: %s)", site.DomainName, mem, cpu)
	return nil
}
