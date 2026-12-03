package watcher

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type ProcessEvent struct {
	EventType   string    `json:"event_type"`
	Trigger     string    `json:"trigger"`
	Severity    string    `json:"severity"`
	Timestamp   time.Time `json:"timestamp"`
	PID         int       `json:"pid"`
	User        string    `json:"user"`
	CommandLine string    `json:"command_line"`
	Message     string    `json:"message"`
}

type ProcessWatcher struct {
	webUsers           map[string]bool
	webUIDs            map[uint32]string
	suspiciousBinaries map[string]bool
}

func NewProcessWatcher(webUsers []string) *ProcessWatcher {
	userMap := make(map[string]bool)
	for _, u := range webUsers {
		u = strings.TrimSpace(u)
		if u != "" {
			userMap[u] = true
		}
	}
	if len(userMap) == 0 {
		userMap["www-data"] = true
		userMap["nobody"] = true
		userMap["nginx"] = true
		userMap["apache"] = true
	}

	uidMap := make(map[uint32]string)
	for uname := range userMap {
		if u, err := user.Lookup(uname); err == nil {
			if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
				uidMap[uint32(uid)] = uname
			}
		}
	}

	bins := map[string]bool{
		"sh":      true,
		"bash":    true,
		"dash":    true,
		"curl":    true,
		"wget":    true,
		"nc":      true,
		"ncat":    true,
		"netcat":  true,
		"python":  true,
		"python3": true,
		"perl":    true,
		"gcc":     true,
	}

	return &ProcessWatcher{
		webUsers:           userMap,
		webUIDs:            uidMap,
		suspiciousBinaries: bins,
	}
}

// InspectProcess checks the exact executable token (basename) rather than arbitrary substrings.
func (p *ProcessWatcher) InspectProcess(pid int, username string, cmdline string) *ProcessEvent {
	if !p.webUsers[username] {
		return nil
	}

	fields := strings.Fields(cmdline)
	if len(fields) == 0 {
		return nil
	}

	// Check primary executable basename (e.g. "/bin/sh" -> "sh", "php-fpm:" -> "php-fpm:")
	execBase := strings.ToLower(filepath.Base(fields[0]))
	if p.suspiciousBinaries[execBase] {
		return &ProcessEvent{
			EventType:   "SECURITY_ALERT",
			Trigger:     "SUSPICIOUS_PROCESS_SPAWN",
			Severity:    "CRITICAL",
			Timestamp:   time.Now(),
			PID:         pid,
			User:        username,
			CommandLine: cmdline,
			Message:     fmt.Sprintf("Web user [%s] spawned suspicious process [PID %d: %s]", username, pid, cmdline),
		}
	}

	return nil
}

// ScanLinuxProcFS inspects active Linux PIDs owned by configured web server users in /proc.
func (p *ProcessWatcher) ScanLinuxProcFS() []*ProcessEvent {
	var alerts []*ProcessEvent

	if len(p.webUIDs) == 0 {
		return alerts
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return alerts
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		procDir := filepath.Join("/proc", entry.Name())
		info, err := os.Stat(procDir)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		uname, matched := p.webUIDs[stat.Uid]
		if !matched {
			continue
		}

		cmdlinePath := filepath.Join(procDir, "cmdline")
		cmdBytes, err := os.ReadFile(cmdlinePath)
		if err != nil {
			continue
		}
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))

		if cmdline != "" {
			if alert := p.InspectProcess(pid, uname, cmdline); alert != nil {
				alerts = append(alerts, alert)
			}
		}
	}

	return alerts
}
