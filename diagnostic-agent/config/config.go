package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

type Config struct {
	ServerID       string
	Environment    string
	CloudEndpoint  string
	APIKey         string
	SpoolDirectory string
	QuarantineDir  string
	AutoQuarantine bool
	WatchPaths     []string
	WebUsers       []string
}

func defaultConfig() *Config {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "vps-node-01"
	}
	return &Config{
		ServerID:       hostname,
		Environment:    "production",
		CloudEndpoint:  "http://127.0.0.1:8080",
		APIKey:         "",
		SpoolDirectory: "/opt/diagnostic-agent/spool",
		QuarantineDir:  "/opt/diagnostic-agent/quarantine",
		AutoQuarantine: false,
		WatchPaths:     []string{},
		WebUsers:       []string{"www-data", "nginx", "apache", "nobody"},
	}
}

func trimYAMLVal(v string) string {
	v = strings.TrimSpace(v)
	if idx := strings.Index(v, " #"); idx != -1 {
		v = strings.TrimSpace(v[:idx])
	}
	v = strings.Trim(v, `"'`)
	return v
}

// LoadConfig parses a YAML config file (key: value + list entries) and applies environment overrides.
func LoadConfig(path string) (*Config, error) {
	cfg := defaultConfig()

	if data, err := os.ReadFile(path); err == nil {
		var currentList string
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			rawLine := scanner.Text()
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}

			if strings.HasPrefix(trimmed, "- ") && currentList != "" {
				item := trimYAMLVal(strings.TrimPrefix(trimmed, "- "))
				if item != "" {
					switch currentList {
					case "watch_paths":
						cfg.WatchPaths = append(cfg.WatchPaths, item)
					case "web_users":
						cfg.WebUsers = append(cfg.WebUsers, item)
					}
				}
				continue
			}

			currentList = ""
			parts := strings.SplitN(trimmed, ":", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(parts[0]))
			val := trimYAMLVal(parts[1])

			switch key {
			case "server_id":
				if val != "" {
					cfg.ServerID = val
				}
			case "environment":
				if val != "" {
					cfg.Environment = val
				}
			case "cloud_endpoint", "panel_endpoint", "api_endpoint":
				if val != "" {
					cfg.CloudEndpoint = strings.TrimRight(val, "/")
				}
			case "api_key":
				cfg.APIKey = val
			case "spool_directory", "spool_dir":
				if val != "" {
					cfg.SpoolDirectory = val
				}
			case "quarantine_dir", "quarantine_directory":
				if val != "" {
					cfg.QuarantineDir = val
				}
			case "auto_quarantine":
				cfg.AutoQuarantine = strings.EqualFold(val, "true") || val == "1"
			case "watch_paths":
				currentList = "watch_paths"
				cfg.WatchPaths = []string{}
			case "web_users":
				currentList = "web_users"
				cfg.WebUsers = []string{}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	// Environment variable overrides
	if v := strings.TrimSpace(os.Getenv("HZ_SERVER_ID")); v != "" {
		cfg.ServerID = v
	}
	if v := strings.TrimSpace(os.Getenv("HZ_PANEL_URL")); v != "" {
		cfg.CloudEndpoint = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("HZ_AGENT_API_KEY")); v != "" {
		cfg.APIKey = v
	}

	// Fallback: read auto-generated agent API key file if APIKey still empty
	if cfg.APIKey == "" {
		if keyData, err := os.ReadFile("/var/lib/hoatzingenz/agent_api_key.txt"); err == nil {
			cfg.APIKey = strings.TrimSpace(string(keyData))
		}
	}

	return cfg, nil
}
