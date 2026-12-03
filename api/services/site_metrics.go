package services

import (
	"bufio"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SiteMetricPoint represents a single timestamped resource sample for one website.
type SiteMetricPoint struct {
	Timestamp     int64   `json:"timestamp"`
	CPUPercent    float64 `json:"cpu_percent"`
	RAMMB         float64 `json:"ram_mb"`
	RAMPercent    float64 `json:"ram_percent"`
	Processes     int     `json:"processes"`
	ReqPerMin     float64 `json:"req_per_min"`
	BandwidthKBps float64 `json:"bandwidth_kbps"`
	DiskMB        float64 `json:"disk_mb"`
}

// SiteProcessInfo describes a single live OS process belonging to a website.
type SiteProcessInfo struct {
	PID        int     `json:"pid"`
	Command    string  `json:"command"`
	CPUPercent float64 `json:"cpu_percent"`
	RAMMB      float64 `json:"ram_mb"`
	State      string  `json:"state"`
}

// SiteMetricsSummary summarizes avg and peak consumption over the requested window.
type SiteMetricsSummary struct {
	CPUAvg        float64 `json:"cpu_avg"`
	CPUPeak       float64 `json:"cpu_peak"`
	CPUPeakAt     int64   `json:"cpu_peak_at"`
	RAMAvgMB      float64 `json:"ram_avg_mb"`
	RAMPeakMB     float64 `json:"ram_peak_mb"`
	RAMPeakAt     int64   `json:"ram_peak_at"`
	PeakProcesses int     `json:"peak_processes"`
	TotalRequests int64   `json:"total_requests"`
}

// SiteMetricsResponse is returned by GET /api/v1/website/metrics.
type SiteMetricsResponse struct {
	Domain         string             `json:"domain"`
	Range          string             `json:"range"`
	HostRAMTotalMB float64            `json:"host_ram_total_mb"`
	HostCPUCores   int                `json:"host_cpu_cores"`
	Current        SiteMetricPoint    `json:"current"`
	Summary        SiteMetricsSummary `json:"summary"`
	Processes      []SiteProcessInfo  `json:"processes"`
	Points         []SiteMetricPoint  `json:"points"`
}

// WebsiteMiniMetrics is a compact summary for website list cards/tables.
type WebsiteMiniMetrics struct {
	Domain     string    `json:"domain"`
	CPUPercent float64   `json:"cpu_percent"`
	RAMMB      float64   `json:"ram_mb"`
	RAMPercent float64   `json:"ram_percent"`
	Processes  int       `json:"processes"`
	DiskMB     float64   `json:"disk_mb"`
	CPUSpark   []float64 `json:"cpu_spark"`
	RAMSpark   []float64 `json:"ram_spark"`
}

type pidCPUSample struct {
	ticks uint64
	at    time.Time
}

type logTailState struct {
	offset int64
	at     time.Time
}

type diskCacheEntry struct {
	mb float64
	at time.Time
}

// SiteMetricsCollector samples per-website CPU, RAM, processes, traffic, and disk usage.
type SiteMetricsCollector struct {
	mu           sync.RWMutex
	db           *DBStore
	memStore     *MemoryStore
	prevPIDCPU   map[int]pidCPUSample
	logTails     map[string]logTailState
	diskCache    map[string]diskCacheEntry
	liveProcs    map[string][]SiteProcessInfo
	livePoints   map[string][]SiteMetricPoint // fallback in-memory ring buffer
	hostRAMMB    float64
	hostCPUCores int
	stopCh       chan struct{}
	started      bool
}

var (
	globalSiteMetrics *SiteMetricsCollector
	siteMetricsMu     sync.Mutex
)

// InitSiteMetricsCollector initializes and starts the global per-website collector.
func InitSiteMetricsCollector(db *DBStore, mem *MemoryStore) *SiteMetricsCollector {
	siteMetricsMu.Lock()
	defer siteMetricsMu.Unlock()
	if globalSiteMetrics != nil {
		return globalSiteMetrics
	}
	c := &SiteMetricsCollector{
		db:           db,
		memStore:     mem,
		prevPIDCPU:   make(map[int]pidCPUSample),
		logTails:     make(map[string]logTailState),
		diskCache:    make(map[string]diskCacheEntry),
		liveProcs:    make(map[string][]SiteProcessInfo),
		livePoints:   make(map[string][]SiteMetricPoint),
		hostRAMMB:    readHostTotalRAMMB(),
		hostCPUCores: runtime.NumCPU(),
		stopCh:       make(chan struct{}),
	}
	globalSiteMetrics = c
	c.Start()
	return c
}

// GetSiteMetricsCollector returns the global collector (initializing a standalone one if needed).
func GetSiteMetricsCollector() *SiteMetricsCollector {
	siteMetricsMu.Lock()
	defer siteMetricsMu.Unlock()
	if globalSiteMetrics == nil {
		globalSiteMetrics = &SiteMetricsCollector{
			prevPIDCPU:   make(map[int]pidCPUSample),
			logTails:     make(map[string]logTailState),
			diskCache:    make(map[string]diskCacheEntry),
			liveProcs:    make(map[string][]SiteProcessInfo),
			livePoints:   make(map[string][]SiteMetricPoint),
			hostRAMMB:    readHostTotalRAMMB(),
			hostCPUCores: runtime.NumCPU(),
			stopCh:       make(chan struct{}),
		}
	}
	return globalSiteMetrics
}

// Start launches the 5-second background collector loop.
func (c *SiteMetricsCollector) Start() {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return
	}
	c.started = true
	c.mu.Unlock()

	go func() {
		// Take an immediate initial sample
		c.CollectAll()
		ticker := time.NewTicker(5 * time.Second)
		pruneTicker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		defer pruneTicker.Stop()

		for {
			select {
			case <-ticker.C:
				c.CollectAll()
			case <-pruneTicker.C:
				if c.db != nil {
					c.db.PruneSiteMetrics(time.Now().Add(-48 * time.Hour).Unix())
				}
			case <-c.stopCh:
				return
			}
		}
	}()
}

// Stop halts the background collector.
func (c *SiteMetricsCollector) Stop() {
	c.mu.Lock()
	if !c.started {
		c.mu.Unlock()
		return
	}
	c.started = false
	close(c.stopCh)
	c.mu.Unlock()
}

func (c *SiteMetricsCollector) registeredDomains() []string {
	seen := make(map[string]struct{})
	var domains []string
	if c.db != nil {
		for _, w := range c.db.GetWebsites() {
			d := strings.ToLower(strings.TrimSpace(w.DomainName))
			if d != "" {
				if _, ok := seen[d]; !ok {
					seen[d] = struct{}{}
					domains = append(domains, d)
				}
			}
		}
	} else if c.memStore != nil {
		for _, w := range c.memStore.GetWebsites() {
			d := strings.ToLower(strings.TrimSpace(w.DomainName))
			if d != "" {
				if _, ok := seen[d]; !ok {
					seen[d] = struct{}{}
					domains = append(domains, d)
				}
			}
		}
	}
	return domains
}

// CollectAll samples all registered websites in one fast /proc pass.
func (c *SiteMetricsCollector) CollectAll() {
	domains := c.registeredDomains()
	if len(domains) == 0 {
		return
	}
	c.collectDomains(domains)
}

func (c *SiteMetricsCollector) collectDomains(domains []string) {
	now := time.Now()
	nowUnix := now.Unix()
	procMap := c.scanProcForDomains(domains, now)

	c.mu.Lock()
	hostRAM := c.hostRAMMB
	if hostRAM <= 0 {
		hostRAM = readHostTotalRAMMB()
		c.hostRAMMB = hostRAM
	}
	c.mu.Unlock()

	for _, d := range domains {
		procs := procMap[d]
		var totalCPU, totalRAM float64
		for _, p := range procs {
			totalCPU += p.CPUPercent
			totalRAM += p.RAMMB
		}
		ramPct := 0.0
		if hostRAM > 0 {
			ramPct = (totalRAM / hostRAM) * 100.0
		}

		reqPerMin, bwKBps := c.measureNginxLogTraffic(d, now)
		diskMB := c.getCachedDiskMB(d, now)

		pt := SiteMetricPoint{
			Timestamp:     nowUnix,
			CPUPercent:    round2(totalCPU),
			RAMMB:         round2(totalRAM),
			RAMPercent:    round2(ramPct),
			Processes:     len(procs),
			ReqPerMin:     round2(reqPerMin),
			BandwidthKBps: round2(bwKBps),
			DiskMB:        round2(diskMB),
		}

		// Sort processes by RAM descending for UI display
		sort.Slice(procs, func(i, j int) bool {
			if procs[i].RAMMB != procs[j].RAMMB {
				return procs[i].RAMMB > procs[j].RAMMB
			}
			return procs[i].CPUPercent > procs[j].CPUPercent
		})

		c.mu.Lock()
		c.liveProcs[d] = procs
		buf := append(c.livePoints[d], pt)
		if len(buf) > 720 {
			buf = buf[len(buf)-720:]
		}
		c.livePoints[d] = buf
		c.mu.Unlock()

		if c.db != nil {
			c.db.SaveSiteMetric(d, pt)
		}
	}
}

// GetSiteMetrics returns full historical + real-time resource metrics for a single website.
func (c *SiteMetricsCollector) GetSiteMetrics(domain, rangeStr string) SiteMetricsResponse {
	d := strings.ToLower(strings.TrimSpace(domain))
	dur, normalizedRange, maxPoints := parseMetricsRange(rangeStr)
	since := time.Now().Add(-dur).Unix()

	// Ensure we have at least one fresh sample for this domain right now if never sampled
	c.mu.RLock()
	_, hasProcs := c.liveProcs[d]
	c.mu.RUnlock()
	if !hasProcs && d != "" {
		c.collectDomains([]string{d})
	}

	var rawPoints []SiteMetricPoint
	if c.db != nil {
		rawPoints = c.db.QuerySiteMetrics(d, since)
	}
	if len(rawPoints) == 0 {
		c.mu.RLock()
		for _, pt := range c.livePoints[d] {
			if pt.Timestamp >= since {
				rawPoints = append(rawPoints, pt)
			}
		}
		c.mu.RUnlock()
	}

	points := downsampleMetricPoints(rawPoints, maxPoints)

	c.mu.RLock()
	procs := append([]SiteProcessInfo(nil), c.liveProcs[d]...)
	hostRAM := c.hostRAMMB
	hostCores := c.hostCPUCores
	c.mu.RUnlock()

	if procs == nil {
		procs = []SiteProcessInfo{}
	}
	if points == nil {
		points = []SiteMetricPoint{}
	}

	var current SiteMetricPoint
	if len(rawPoints) > 0 {
		current = rawPoints[len(rawPoints)-1]
	}

	summary := computeMetricsSummary(rawPoints)

	return SiteMetricsResponse{
		Domain:         d,
		Range:          normalizedRange,
		HostRAMTotalMB: round2(hostRAM),
		HostCPUCores:   hostCores,
		Current:        current,
		Summary:        summary,
		Processes:      procs,
		Points:         points,
	}
}

// GetAllSiteSummaries returns a lightweight snapshot + sparklines for all websites.
func (c *SiteMetricsCollector) GetAllSiteSummaries() map[string]WebsiteMiniMetrics {
	domains := c.registeredDomains()
	out := make(map[string]WebsiteMiniMetrics, len(domains))

	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, d := range domains {
		pts := c.livePoints[d]
		var latest SiteMetricPoint
		if len(pts) > 0 {
			latest = pts[len(pts)-1]
		}
		sparkStart := 0
		if len(pts) > 18 {
			sparkStart = len(pts) - 18
		}
		cpuSpark := make([]float64, 0, len(pts)-sparkStart)
		ramSpark := make([]float64, 0, len(pts)-sparkStart)
		for _, p := range pts[sparkStart:] {
			cpuSpark = append(cpuSpark, p.CPUPercent)
			ramSpark = append(ramSpark, p.RAMMB)
		}
		out[d] = WebsiteMiniMetrics{
			Domain:     d,
			CPUPercent: latest.CPUPercent,
			RAMMB:      latest.RAMMB,
			RAMPercent: latest.RAMPercent,
			Processes:  latest.Processes,
			DiskMB:     latest.DiskMB,
			CPUSpark:   cpuSpark,
			RAMSpark:   ramSpark,
		}
	}
	return out
}

func parseMetricsRange(r string) (time.Duration, string, int) {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "5m":
		return 5 * time.Minute, "5m", 60
	case "15m", "":
		return 15 * time.Minute, "15m", 90
	case "1h":
		return 1 * time.Hour, "1h", 90
	case "6h":
		return 6 * time.Hour, "6h", 96
	case "24h":
		return 24 * time.Hour, "24h", 96
	default:
		return 15 * time.Minute, "15m", 90
	}
}

func downsampleMetricPoints(pts []SiteMetricPoint, maxPoints int) []SiteMetricPoint {
	if len(pts) <= maxPoints || maxPoints <= 0 {
		return pts
	}
	bucketSize := float64(len(pts)) / float64(maxPoints)
	out := make([]SiteMetricPoint, 0, maxPoints)
	for i := 0; i < maxPoints; i++ {
		start := int(math.Floor(float64(i) * bucketSize))
		end := int(math.Floor(float64(i+1) * bucketSize))
		if end <= start {
			end = start + 1
		}
		if end > len(pts) {
			end = len(pts)
		}
		if start >= len(pts) {
			break
		}
		slice := pts[start:end]
		var cpuSum, ramSum, ramPctSum, reqSum, bwSum, diskMax float64
		var maxProcs int
		for _, p := range slice {
			cpuSum += p.CPUPercent
			ramSum += p.RAMMB
			ramPctSum += p.RAMPercent
			reqSum += p.ReqPerMin
			bwSum += p.BandwidthKBps
			if p.Processes > maxProcs {
				maxProcs = p.Processes
			}
			if p.DiskMB > diskMax {
				diskMax = p.DiskMB
			}
		}
		n := float64(len(slice))
		out = append(out, SiteMetricPoint{
			Timestamp:     slice[len(slice)-1].Timestamp,
			CPUPercent:    round2(cpuSum / n),
			RAMMB:         round2(ramSum / n),
			RAMPercent:    round2(ramPctSum / n),
			Processes:     maxProcs,
			ReqPerMin:     round2(reqSum / n),
			BandwidthKBps: round2(bwSum / n),
			DiskMB:        round2(diskMax),
		})
	}
	return out
}

func computeMetricsSummary(pts []SiteMetricPoint) SiteMetricsSummary {
	if len(pts) == 0 {
		return SiteMetricsSummary{}
	}
	var sum SiteMetricsSummary
	var cpuTotal, ramTotal, reqTotal float64
	for _, p := range pts {
		cpuTotal += p.CPUPercent
		ramTotal += p.RAMMB
		reqTotal += p.ReqPerMin / 12.0 // approx per 5s interval
		if p.CPUPercent >= sum.CPUPeak {
			sum.CPUPeak = p.CPUPercent
			sum.CPUPeakAt = p.Timestamp
		}
		if p.RAMMB >= sum.RAMPeakMB {
			sum.RAMPeakMB = p.RAMMB
			sum.RAMPeakAt = p.Timestamp
		}
		if p.Processes > sum.PeakProcesses {
			sum.PeakProcesses = p.Processes
		}
	}
	n := float64(len(pts))
	sum.CPUAvg = round2(cpuTotal / n)
	sum.RAMAvgMB = round2(ramTotal / n)
	sum.CPUPeak = round2(sum.CPUPeak)
	sum.RAMPeakMB = round2(sum.RAMPeakMB)
	sum.TotalRequests = int64(math.Round(reqTotal))
	return sum
}

// scanProcForDomains reads /proc directly to gather real per-website CPU% and RAM MB.
func (c *SiteMetricsCollector) scanProcForDomains(domains []string, now time.Time) map[string][]SiteProcessInfo {
	result := make(map[string][]SiteProcessInfo, len(domains))
	for _, d := range domains {
		result[d] = []SiteProcessInfo{}
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}

	seenPIDs := make(map[int]struct{})
	const clkTck = 100.0 // Linux USER_HZ is 100 on x86_64/arm64

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		cmdlineBytes, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(cmdlineBytes) == 0 {
			continue
		}
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdlineBytes), "\x00", " "))
		if cmdline == "" {
			continue
		}

		matchedDomain := matchProcessToDomain(cmdline, e.Name(), domains)
		if matchedDomain == "" {
			continue
		}

		seenPIDs[pid] = struct{}{}
		ramMB := readProcRSSMB(e.Name())
		ticks, state := readProcCPUTicks(e.Name())

		cpuPct := 0.0
		if prev, ok := c.prevPIDCPU[pid]; ok {
			elapsed := now.Sub(prev.at).Seconds()
			if elapsed > 0.1 && ticks >= prev.ticks {
				deltaTicks := float64(ticks - prev.ticks)
				cpuPct = (deltaTicks / clkTck / elapsed) * 100.0
			}
		}
		c.prevPIDCPU[pid] = pidCPUSample{ticks: ticks, at: now}

		result[matchedDomain] = append(result[matchedDomain], SiteProcessInfo{
			PID:        pid,
			Command:    cmdline,
			CPUPercent: round2(cpuPct),
			RAMMB:      round2(ramMB),
			State:      state,
		})
	}

	// Prune exited PIDs from previous sample map
	for pid := range c.prevPIDCPU {
		if _, ok := seenPIDs[pid]; !ok {
			delete(c.prevPIDCPU, pid)
		}
	}

	return result
}

func matchProcessToDomain(cmdline, pidStr string, domains []string) string {
	lowerCmd := strings.ToLower(cmdline)

	// Skip the control panel server & nginx master/workers & shell utilities
	if strings.Contains(lowerCmd, "hoatzingenz-protection/bin/server") ||
		strings.HasPrefix(lowerCmd, "nginx:") ||
		strings.HasPrefix(lowerCmd, "grep ") {
		return ""
	}

	// 1. Exact PHP-FPM pool match: "php-fpm: pool <domain>"
	if strings.HasPrefix(lowerCmd, "php-fpm: pool ") {
		poolName := strings.TrimSpace(strings.TrimPrefix(lowerCmd, "php-fpm: pool "))
		for _, d := range domains {
			if poolName == d {
				return d
			}
		}
		return ""
	}

	// 2. Command line contains site directory or domain (Node.js, Python, Go, WP-CLI, queue workers)
	webRoot := strings.ToLower(WebRootBase())
	for _, d := range domains {
		sitePath := webRoot + "/" + d
		if strings.Contains(lowerCmd, sitePath) || strings.Contains(lowerCmd, "/"+d+"/") || strings.HasSuffix(lowerCmd, "/"+d) {
			return d
		}
	}

	// 3. Check process CWD (/proc/<pid>/cwd) for Node/Python apps running inside site directory
	if cwd, err := os.Readlink(filepath.Join("/proc", pidStr, "cwd")); err == nil {
		lowerCwd := strings.ToLower(cwd)
		for _, d := range domains {
			sitePath := webRoot + "/" + d
			if lowerCwd == sitePath || strings.HasPrefix(lowerCwd, sitePath+"/") {
				return d
			}
		}
	}

	return ""
}

func readProcRSSMB(pidStr string) float64 {
	f, err := os.Open(filepath.Join("/proc", pidStr, "status"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return kb / 1024.0
				}
			}
			break
		}
	}
	return 0
}

func readProcCPUTicks(pidStr string) (uint64, string) {
	b, err := os.ReadFile(filepath.Join("/proc", pidStr, "stat"))
	if err != nil {
		return 0, "?"
	}
	s := string(b)
	// Fields after the closing ')' of comm are space-separated starting at field 3 (state)
	rparen := strings.LastIndex(s, ")")
	if rparen < 0 || rparen+2 >= len(s) {
		return 0, "?"
	}
	fields := strings.Fields(s[rparen+2:])
	// fields[0] = state (field 3), fields[11] = utime (field 14), fields[12] = stime (field 15)
	if len(fields) < 13 {
		return 0, "?"
	}
	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)
	return utime + stime, fields[0]
}

func readHostTotalRAMMB() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 4096.0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil && kb > 0 {
					return kb / 1024.0
				}
			}
			break
		}
	}
	return 4096.0
}

func (c *SiteMetricsCollector) measureNginxLogTraffic(domain string, now time.Time) (reqPerMin float64, bwKBps float64) {
	logPath := "/var/log/nginx/" + domain + "_access.log"
	fi, err := os.Stat(logPath)
	if err != nil {
		return 0, 0
	}
	size := fi.Size()

	c.mu.Lock()
	prev, ok := c.logTails[domain]
	if !ok {
		c.logTails[domain] = logTailState{offset: size, at: now}
		c.mu.Unlock()
		return 0, 0
	}
	elapsed := now.Sub(prev.at).Seconds()
	if elapsed <= 0 {
		c.mu.Unlock()
		return 0, 0
	}
	startOffset := prev.offset
	if size < startOffset {
		// Log was rotated
		startOffset = 0
	}
	c.logTails[domain] = logTailState{offset: size, at: now}
	c.mu.Unlock()

	if size <= startOffset {
		return 0, 0
	}

	f, err := os.Open(logPath)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	if _, err := f.Seek(startOffset, 0); err != nil {
		return 0, 0
	}

	// Cap read to 2 MB per tick
	maxRead := size - startOffset
	if maxRead > 2<<20 {
		maxRead = 2 << 20
	}
	buf := make([]byte, maxRead)
	n, _ := f.Read(buf)
	if n <= 0 {
		return 0, 0
	}
	lines := strings.Split(strings.TrimSpace(string(buf[:n])), "\n")
	reqCount := 0
	var bytesSent int64
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		reqCount++
		// Standard Nginx combined format: ... "GET / HTTP/1.1" 200 12345 "..."
		parts := strings.Split(line, "\"")
		if len(parts) >= 3 {
			statusAndBytes := strings.Fields(parts[2])
			if len(statusAndBytes) >= 2 {
				if b, err := strconv.ParseInt(statusAndBytes[1], 10, 64); err == nil {
					bytesSent += b
				}
			}
		}
	}
	reqPerMin = (float64(reqCount) / elapsed) * 60.0
	bwKBps = (float64(bytesSent) / 1024.0) / elapsed
	return reqPerMin, bwKBps
}

func (c *SiteMetricsCollector) getCachedDiskMB(domain string, now time.Time) float64 {
	c.mu.RLock()
	entry, ok := c.diskCache[domain]
	c.mu.RUnlock()
	if ok && now.Sub(entry.at) < 60*time.Second {
		return entry.mb
	}
	docRoot := SiteRootDir(domain)
	mb := 0.0
	if out, err := exec.Command("du", "-sk", docRoot).Output(); err == nil {
		fields := strings.Fields(string(out))
		if len(fields) > 0 {
			if kb, err := strconv.ParseFloat(fields[0], 64); err == nil {
				mb = kb / 1024.0
			}
		}
	}
	c.mu.Lock()
	c.diskCache[domain] = diskCacheEntry{mb: mb, at: now}
	c.mu.Unlock()
	return mb
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// ---------------- DBStore persistence helpers for site_metrics ----------------

// SaveSiteMetric stores a single website resource sample in SQLite.
func (s *DBStore) SaveSiteMetric(domain string, pt SiteMetricPoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(
		`INSERT INTO site_metrics (domain, ts, cpu_percent, ram_mb, ram_percent, processes, req_per_min, bandwidth_kbps, disk_mb)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		domain, pt.Timestamp, pt.CPUPercent, pt.RAMMB, pt.RAMPercent, pt.Processes, pt.ReqPerMin, pt.BandwidthKBps, pt.DiskMB,
	)
}

// QuerySiteMetrics returns time-ordered samples for a website since unix timestamp `since`.
func (s *DBStore) QuerySiteMetrics(domain string, since int64) []SiteMetricPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(
		`SELECT ts, cpu_percent, ram_mb, ram_percent, processes, req_per_min, bandwidth_kbps, disk_mb
		 FROM site_metrics WHERE domain = ? AND ts >= ? ORDER BY ts ASC`,
		domain, since,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	pts := make([]SiteMetricPoint, 0, 128)
	for rows.Next() {
		var p SiteMetricPoint
		if err := rows.Scan(&p.Timestamp, &p.CPUPercent, &p.RAMMB, &p.RAMPercent, &p.Processes, &p.ReqPerMin, &p.BandwidthKBps, &p.DiskMB); err == nil {
			pts = append(pts, p)
		}
	}
	return pts
}

// PruneSiteMetrics deletes website metric rows older than `olderThanUnix`.
func (s *DBStore) PruneSiteMetrics(olderThanUnix int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM site_metrics WHERE ts < ?`, olderThanUnix)
}
