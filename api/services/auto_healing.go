package services

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"hoatzingenz-protection/api/models"
)

type AutoHealIncident struct {
	ID           string    `json:"id"`
	DomainName   string    `json:"domain_name"`
	ErrorPattern string    `json:"error_pattern"`
	Severity     string    `json:"severity"`
	AutoFixed    bool      `json:"auto_fixed"`
	ActionTaken  string    `json:"action_taken"`
	CreatedAt    time.Time `json:"created_at"`
}

var (
	autoHealMu      sync.RWMutex
	recentIncidents []AutoHealIncident
)

func StartAutoHealingDaemon(v *VHostAutomationEngine, getSitesFunc func() []models.Website) {
	go func() {
		log.Println("[AUTO-HEAL] Autonomous Diagnostic & Auto-Healing Daemon active (60s check ticker)")
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()

		for range ticker.C {
			sites := getSitesFunc()
			for _, site := range sites {
				if site.DeepDiagnosticsEnabled {
					InspectAndAutoHealSite(v, site)
				}
			}
		}
	}()
}

func InspectAndAutoHealSite(v *VHostAutomationEngine, site models.Website) *AutoHealIncident {
	if !ValidDomain(site.DomainName) {
		return nil
	}
	accessLog := fmt.Sprintf("/var/log/nginx/%s_access.log", site.DomainName)
	errorLog := fmt.Sprintf("/var/log/nginx/%s_error.log", site.DomainName)

	errContent, _ := TailLogFile(errorLog, 50)
	accContent, _ := TailLogFile(accessLog, 100)

	var incident *AutoHealIncident

	if strings.Contains(errContent, "502 Bad Gateway") || strings.Contains(errContent, "connect() to unix:/run/php/") {
		svc := fpmService(site.PHPVersion)
		autoFixed := false
		action := fmt.Sprintf("Detected PHP-FPM socket failure; restart %s manually", svc)
		if v != nil && v.Live() {
			if err := exec.Command("systemctl", "restart", svc).Run(); err == nil {
				autoFixed = true
				action = "Restarted PHP-FPM service: " + svc
			} else {
				action = fmt.Sprintf("Attempted restart of %s but failed: %v", svc, err)
			}
		}
		incident = &AutoHealIncident{
			ID:           fmt.Sprintf("INC-%d", time.Now().UnixNano()),
			DomainName:   site.DomainName,
			ErrorPattern: "PHP-FPM Socket Unresponsive (HTTP 502)",
			Severity:     "CRITICAL",
			AutoFixed:    autoFixed,
			ActionTaken:  action,
			CreatedAt:    time.Now(),
		}
	} else if strings.Contains(errContent, "Allowed memory size of") {
		incident = &AutoHealIncident{
			ID:           fmt.Sprintf("INC-%d", time.Now().UnixNano()),
			DomainName:   site.DomainName,
			ErrorPattern: "PHP Memory Exhausted (memory_limit)",
			Severity:     "HIGH",
			AutoFixed:    false,
			ActionTaken:  "Detected PHP memory_limit exhaustion in error log; increase memory_limit in PHP Settings",
			CreatedAt:    time.Now(),
		}
	} else if strings.Contains(accContent, " 500 ") {
		incident = &AutoHealIncident{
			ID:           fmt.Sprintf("INC-%d", time.Now().UnixNano()),
			DomainName:   site.DomainName,
			ErrorPattern: "Application HTTP 500 Internal Error",
			Severity:     "HIGH",
			AutoFixed:    false,
			ActionTaken:  "Detected HTTP 500 responses in access log; inspect application and PHP-FPM error logs",
			CreatedAt:    time.Now(),
		}
	}

	if incident != nil {
		autoHealMu.Lock()
		recentIncidents = append([]AutoHealIncident{*incident}, recentIncidents...)
		if len(recentIncidents) > 50 {
			recentIncidents = recentIncidents[:50]
		}
		autoHealMu.Unlock()
		log.Printf("[AUTO-HEAL INCIDENT] %s - %s: %s", incident.DomainName, incident.ErrorPattern, incident.ActionTaken)
	}

	return incident
}

func GetAutoHealIncidents() []AutoHealIncident {
	autoHealMu.RLock()
	defer autoHealMu.RUnlock()
	if len(recentIncidents) == 0 {
		return []AutoHealIncident{}
	}
	out := make([]AutoHealIncident, len(recentIncidents))
	copy(out, recentIncidents)
	return out
}

// TailLogFile reads at most the last 64KB of a log file and returns the last maxLines lines.
func TailLogFile(path string, maxLines int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	const maxBytes = 64 * 1024
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	start := info.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", err
	}

	lines := strings.Split(string(data), "\n")
	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n"), nil
}

func SyncDiagnosticAgentConfig(sites []models.Website) error {
	enabledTargets := make([]map[string]interface{}, 0)
	for _, s := range sites {
		if s.DeepDiagnosticsEnabled && ValidDomain(s.DomainName) {
			docRoot := s.DocumentRoot
			if docRoot == "" {
				docRoot = "/var/www/html/" + s.DomainName
			}
			enabledTargets = append(enabledTargets, map[string]interface{}{
				"domain_name":   s.DomainName,
				"document_root": docRoot,
				"enabled":       true,
				"updated_at":    time.Now().Format(time.RFC3339),
			})
		}
	}

	data, err := json.MarshalIndent(enabledTargets, "", "  ")
	if err != nil {
		return err
	}

	_ = os.MkdirAll("/var/lib/hoatzingenz", 0700)
	_ = os.WriteFile("/var/lib/hoatzingenz/diagnostic_sites.json", data, 0640)
	_ = os.MkdirAll("/etc/diagnostic-agent", 0750)
	_ = os.WriteFile("/etc/diagnostic-agent/enabled_sites.json", data, 0640)
	return nil
}
