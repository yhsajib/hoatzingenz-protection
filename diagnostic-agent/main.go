package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hoatzingenz/diagnostic-agent/config"
	"github.com/hoatzingenz/diagnostic-agent/spool"
	"github.com/hoatzingenz/diagnostic-agent/watcher"
)

type DiagnosticSiteTarget struct {
	DomainName   string `json:"domain_name"`
	DocumentRoot string `json:"document_root"`
	Enabled      bool   `json:"enabled"`
}

func getActiveDiagnosticTargets() []DiagnosticSiteTarget {
	candidateFiles := []string{
		"/var/lib/hoatzingenz/diagnostic_sites.json",
		"/etc/diagnostic-agent/enabled_sites.json",
	}
	for _, f := range candidateFiles {
		data, err := os.ReadFile(f)
		if err == nil {
			var targets []DiagnosticSiteTarget
			if err := json.Unmarshal(data, &targets); err == nil {
				var active []DiagnosticSiteTarget
				for _, t := range targets {
					if t.Enabled && t.DocumentRoot != "" {
						active = append(active, t)
					}
				}
				return active
			}
		}
	}
	return nil
}

func targetsSignature(targets []DiagnosticSiteTarget) string {
	domains := make([]string, 0, len(targets))
	for _, t := range targets {
		domains = append(domains, t.DomainName+"="+t.DocumentRoot)
	}
	sort.Strings(domains)
	return strings.Join(domains, "|")
}

func postJSON(client *http.Client, url, apiKey string, payload interface{}) error {
	if url == "" || apiKey == "" {
		return fmt.Errorf("endpoint or api_key not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Key", apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("panel API returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type cpuSample struct {
	total uint64
	idle  uint64
}

func readCPU() cpuSample {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuSample{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			f := strings.Fields(line)
			var s cpuSample
			for i := 1; i < len(f); i++ {
				v, _ := strconv.ParseUint(f[i], 10, 64)
				s.total += v
				if i == 4 || i == 5 {
					s.idle += v
				}
			}
			return s
		}
	}
	return cpuSample{}
}

func collectMetricPayload(serverID string, prevCPU *cpuSample) map[string]interface{} {
	cur := readCPU()
	cpuPct := 0.0
	if prevCPU.total > 0 && cur.total > prevCPU.total {
		dt := float64(cur.total - prevCPU.total)
		di := float64(cur.idle - prevCPU.idle)
		cpuPct = math.Round(((dt-di)/dt)*1000) / 10
	}
	*prevCPU = cur

	ramPct := 0.0
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var tot, avail uint64
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if f[0] == "MemTotal:" {
				tot, _ = strconv.ParseUint(f[1], 10, 64)
			} else if f[0] == "MemAvailable:" {
				avail, _ = strconv.ParseUint(f[1], 10, 64)
			}
		}
		if tot > 0 {
			ramPct = math.Round((float64(tot-avail)/float64(tot))*1000) / 10
		}
	}

	diskPct := 0.0
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		diskPct = math.Round((float64(st.Blocks-st.Bavail)/float64(st.Blocks))*1000) / 10
	}

	var l1, l5, l15 float64
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(data))
		if len(f) >= 3 {
			l1, _ = strconv.ParseFloat(f[0], 64)
			l5, _ = strconv.ParseFloat(f[1], 64)
			l15, _ = strconv.ParseFloat(f[2], 64)
		}
	}

	return map[string]interface{}{
		"server_id":    serverID,
		"cpu_percent":  cpuPct,
		"ram_percent":  ramPct,
		"disk_percent": diskPct,
		"load_1min":    l1,
		"load_5min":    l5,
		"load_15min":   l15,
	}
}

func main() {
	configPath := flag.String("config", "/etc/diagnostic-agent/config.yaml", "Path to configuration file")
	flag.Parse()

	log.Println("==================================================================")
	log.Println(" Starting HoatzinGenz Diagnostic & Security Protection Agent")
	log.Println(" Mode: Production Host Telemetry & Targeted FIM Protection")
	log.Println("==================================================================")

	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("[FATAL] Failed to load configuration: %v", err)
	}

	log.Printf("[INFO] Agent ID: %s | Environment: %s | Panel API: %s", cfg.ServerID, cfg.Environment, cfg.CloudEndpoint)

	spooler, err := spool.NewSpoolManager(cfg.SpoolDirectory, 52428800)
	if err != nil {
		log.Printf("[WARN] Failed to initialize spool manager: %v", err)
	} else {
		log.Printf("[INFO] Spool manager initialized at %s", cfg.SpoolDirectory)
	}

	httpClient := &http.Client{Timeout: 8 * time.Second}
	telemetryURL := cfg.CloudEndpoint + "/api/v1/security/telemetry"
	metricsURL := cfg.CloudEndpoint + "/api/v1/agent/metrics"

	shipEvent := func(evtType, severity, targetPath, msg string, quarantined bool) {
		payload := map[string]interface{}{
			"event_type":     evtType,
			"severity":       severity,
			"source":         "diagnostic-agent",
			"server_id":      cfg.ServerID,
			"target_path":    targetPath,
			"payload":        msg,
			"is_quarantined": quarantined,
		}
		if err := postJSON(httpClient, telemetryURL, cfg.APIKey, payload); err != nil {
			log.Printf("[WARN] Could not ship telemetry event to panel (%v); spooling locally", err)
			if spooler != nil {
				if raw, mErr := json.Marshal(payload); mErr == nil {
					_ = spooler.WriteEvent(raw)
				}
			}
		}
	}

	fim := watcher.NewFIMWatcher(cfg.WatchPaths, cfg.QuarantineDir, cfg.AutoQuarantine)
	procWatcher := watcher.NewProcessWatcher(cfg.WebUsers)
	prevCPU := readCPU()

	// Start inotify watcher if static WatchPaths are configured
	if len(cfg.WatchPaths) > 0 {
		if err := fim.StartInotifyWatcher(func(e watcher.Event) {
			log.Printf("[FIM ALERT] %s", e.Message)
			shipEvent(e.Trigger, strings.ToLower(e.Severity), e.FilePath, e.Message, e.Quarantined)
		}); err != nil {
			log.Printf("[WARN] Failed to start inotify watcher: %v", err)
		}
	}

	runScan := func(targets []DiagnosticSiteTarget) {
		for _, t := range targets {
			events, err := fim.ScanUploadsSubdirs(t.DocumentRoot)
			if err != nil {
				log.Printf("[WARN] FIM scan error for %s: %v", t.DomainName, err)
				continue
			}
			for _, e := range events {
				log.Printf("[ALERT] %s (%s)", e.Message, t.DomainName)
				shipEvent(e.Trigger, strings.ToLower(e.Severity), e.FilePath, e.Message, e.Quarantined)
			}
		}
		for _, realAlert := range procWatcher.ScanLinuxProcFS() {
			log.Printf("[SECURITY ALERT] %s", realAlert.Message)
			shipEvent(realAlert.Trigger, strings.ToLower(realAlert.Severity), fmt.Sprintf("/proc/%d", realAlert.PID), realAlert.Message, false)
		}
	}

	activeTargets := getActiveDiagnosticTargets()
	lastSig := targetsSignature(activeTargets)
	runScan(activeTargets)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// 1. Ship real host CPU/RAM/Disk/Load metrics to panel
			metric := collectMetricPayload(cfg.ServerID, &prevCPU)
			if err := postJSON(httpClient, metricsURL, cfg.APIKey, metric); err != nil {
				log.Printf("[WARN] Metric report failed: %v", err)
			}

			// 2. Check target list changes & run upload/process scans
			currentTargets := getActiveDiagnosticTargets()
			sig := targetsSignature(currentTargets)
			if sig != lastSig {
				lastSig = sig
				log.Printf("[DEEP-DIAGNOSTIC] Target set updated (%d active site(s))", len(currentTargets))
			}
			runScan(currentTargets)

		case s := <-sigCh:
			log.Printf("[INFO] Received signal %v, shutting down diagnostic agent cleanly.", s)
			return
		}
	}
}
