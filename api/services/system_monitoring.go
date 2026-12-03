package services

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"hoatzingenz-protection/api/models"
)

type MonitoringService struct {
	mu            sync.Mutex
	sparklines    []models.SystemSparklinePoint
	lastCPUTotal  uint64
	lastCPUIdle   uint64
	lastNetRx     uint64
	lastNetTx     uint64
	lastDiskSects uint64
	lastSampleAt  time.Time
}

var globalMonitor *MonitoringService
var monitorOnce sync.Once

func GetMonitoringService() *MonitoringService {
	monitorOnce.Do(func() {
		globalMonitor = &MonitoringService{
			sparklines: make([]models.SystemSparklinePoint, 0, 30),
		}
		// Prime initial counters from /proc
		globalMonitor.sampleLocked()
	})
	return globalMonitor
}

func readHostCPUCounters() (total, idle uint64) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 { // idle + iowait
					idle += v
				}
			}
			break
		}
	}
	return total, idle
}

func readHostRAMPercent() float64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 {
		return 0
	}
	used := float64(totalKB-availKB) / float64(totalKB) * 100.0
	return math.Round(used*10) / 10
}

func readHostNetBytes() (rxBytes, txBytes uint64) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "lo" || iface == "" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) >= 9 {
			rx, _ := strconv.ParseUint(fields[0], 10, 64)
			tx, _ := strconv.ParseUint(fields[8], 10, 64)
			rxBytes += rx
			txBytes += tx
		}
	}
	return rxBytes, txBytes
}

func readHostDiskSectors() uint64 {
	data, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return 0
	}
	var total uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		name := fields[2]
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		rd, _ := strconv.ParseUint(fields[5], 10, 64)
		wr, _ := strconv.ParseUint(fields[9], 10, 64)
		total += rd + wr
	}
	return total
}

func (m *MonitoringService) sampleLocked() models.SystemSparklinePoint {
	now := time.Now()
	total, idle := readHostCPUCounters()
	rx, tx := readHostNetBytes()
	sects := readHostDiskSectors()

	var cpuPct, rxKBps, txKBps, diskMBps float64
	if !m.lastSampleAt.IsZero() {
		dt := now.Sub(m.lastSampleAt).Seconds()
		if dt > 0.1 {
			if total > m.lastCPUTotal {
				dTotal := float64(total - m.lastCPUTotal)
				dIdle := float64(idle - m.lastCPUIdle)
				cpuPct = math.Round(((dTotal-dIdle)/dTotal)*1000) / 10
				if cpuPct < 0 {
					cpuPct = 0
				}
			}
			if rx >= m.lastNetRx {
				rxKBps = math.Round((float64(rx-m.lastNetRx)/1024.0/dt)*10) / 10
			}
			if tx >= m.lastNetTx {
				txKBps = math.Round((float64(tx-m.lastNetTx)/1024.0/dt)*10) / 10
			}
			if sects >= m.lastDiskSects {
				// 512 bytes per sector
				diskMBps = math.Round((float64(sects-m.lastDiskSects)*512.0/(1024.0*1024.0)/dt)*100) / 100
			}
		}
	}

	m.lastCPUTotal = total
	m.lastCPUIdle = idle
	m.lastNetRx = rx
	m.lastNetTx = tx
	m.lastDiskSects = sects
	m.lastSampleAt = now

	pt := models.SystemSparklinePoint{
		Timestamp: now.Unix(),
		CPU:       cpuPct,
		RAM:       readHostRAMPercent(),
		DiskIO:    diskMBps,
		NetworkTx: txKBps,
		NetworkRx: rxKBps,
	}

	if len(m.sparklines) >= 30 {
		m.sparklines = append(m.sparklines[1:], pt)
	} else {
		m.sparklines = append(m.sparklines, pt)
	}
	return pt
}

func (m *MonitoringService) GetSparklines() []models.SystemSparklinePoint {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sampleLocked()
	out := make([]models.SystemSparklinePoint, len(m.sparklines))
	copy(out, m.sparklines)
	return out
}

// GetDomainBandwidth parses real Nginx access logs for a validated domain.
func (m *MonitoringService) GetDomainBandwidth(domain string) models.DomainBandwidth {
	result := models.DomainBandwidth{
		Domain:     domain,
		BytesSent:  0,
		HumanSize:  "0.00 MB",
		RequestCnt: 0,
	}
	if !ValidDomain(domain) {
		return result
	}

	candidates := []string{
		fmt.Sprintf("/var/log/nginx/%s_access.log", domain),
		fmt.Sprintf("/var/log/nginx/%s.access.log", domain),
	}

	var logPath string
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			logPath = c
			break
		}
	}
	if logPath == "" {
		return result
	}

	f, err := os.Open(logPath)
	if err != nil {
		return result
	}
	defer f.Close()

	// Cap read to last 5MB so huge access logs never stall requests
	if info, err := f.Stat(); err == nil && info.Size() > 5*1024*1024 {
		_, _ = f.Seek(-5*1024*1024, 2)
	}

	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 512*1024)
	var bytesSent, reqCount int64
	for scanner.Scan() {
		line := scanner.Text()
		// Combined log format: ... "METHOD /path HTTP/1.1" STATUS BYTES ...
		idx := strings.Index(line, `" `)
		if idx < 0 {
			continue
		}
		rest := strings.Fields(line[idx+2:])
		if len(rest) >= 2 {
			reqCount++
			if b, err := strconv.ParseInt(rest[1], 10, 64); err == nil && b > 0 {
				bytesSent += b
			}
		}
	}

	result.BytesSent = bytesSent
	result.RequestCnt = reqCount
	switch {
	case bytesSent >= 1024*1024*1024:
		result.HumanSize = fmt.Sprintf("%.2f GB", float64(bytesSent)/(1024*1024*1024))
	case bytesSent >= 1024*1024:
		result.HumanSize = fmt.Sprintf("%.2f MB", float64(bytesSent)/(1024*1024))
	case bytesSent >= 1024:
		result.HumanSize = fmt.Sprintf("%.2f KB", float64(bytesSent)/1024)
	default:
		result.HumanSize = fmt.Sprintf("%d B", bytesSent)
	}
	return result
}
