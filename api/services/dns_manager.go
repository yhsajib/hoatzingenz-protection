package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"hoatzingenz-protection/api/models"
)

type DNSManager struct {
	mu       sync.Mutex
	records  map[string][]models.DNSRecord
	cfCfg    models.CloudflareConfig
	dataFile string
}

var globalDNS *DNSManager
var dnsOnce sync.Once

func GetDNSManager() *DNSManager {
	dnsOnce.Do(func() {
		dataFile := "/var/lib/hoatzingenz/dns_records.json"
		if err := os.MkdirAll("/var/lib/hoatzingenz", 0700); err != nil {
			_ = os.MkdirAll("./data", 0700)
			dataFile = "./data/dns_records.json"
		}
		d := &DNSManager{
			records:  make(map[string][]models.DNSRecord),
			dataFile: dataFile,
		}
		d.loadLocked()
		globalDNS = d
	})
	return globalDNS
}

func (d *DNSManager) loadLocked() {
	data, err := os.ReadFile(d.dataFile)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &d.records)
}

func (d *DNSManager) saveLocked() {
	if data, err := json.MarshalIndent(d.records, "", "  "); err == nil {
		_ = os.WriteFile(d.dataFile, data, 0600)
	}
}

func (d *DNSManager) AddRecord(rec models.DNSRecord) (*models.DNSRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	rec.Domain = strings.TrimSpace(rec.Domain)
	if !ValidDomain(rec.Domain) {
		return nil, fmt.Errorf("invalid domain name")
	}
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	switch rec.Type {
	case "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA":
	default:
		return nil, fmt.Errorf("unsupported DNS record type: %s", rec.Type)
	}
	if strings.TrimSpace(rec.Name) == "" || strings.TrimSpace(rec.Value) == "" {
		return nil, fmt.Errorf("record name and value are required")
	}

	rec.ID = fmt.Sprintf("dns_%d", time.Now().UnixNano())
	if rec.TTL <= 0 {
		rec.TTL = 3600
	}

	d.records[rec.Domain] = append(d.records[rec.Domain], rec)
	d.saveLocked()
	cp := rec
	return &cp, nil
}

func (d *DNSManager) GetRecords(domain string) []models.DNSRecord {
	d.mu.Lock()
	defer d.mu.Unlock()

	if domain == "" {
		out := make([]models.DNSRecord, 0)
		for _, list := range d.records {
			out = append(out, list...)
		}
		return out
	}
	list := d.records[domain]
	out := make([]models.DNSRecord, len(list))
	copy(out, list)
	return out
}

func (d *DNSManager) DeleteRecord(domain string, id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	list := d.records[domain]
	updated := make([]models.DNSRecord, 0, len(list))
	found := false
	for _, r := range list {
		if r.ID == id {
			found = true
			continue
		}
		updated = append(updated, r)
	}
	if found {
		d.records[domain] = updated
		d.saveLocked()
	}
	return found
}

func (d *DNSManager) SyncCloudflare(domain string, cfg models.CloudflareConfig) error {
	d.mu.Lock()
	d.cfCfg = cfg
	recs := make([]models.DNSRecord, len(d.records[domain]))
	copy(recs, d.records[domain])
	d.mu.Unlock()

	if strings.TrimSpace(cfg.APIToken) == "" || strings.TrimSpace(cfg.ZoneID) == "" {
		return fmt.Errorf("Cloudflare API token and Zone ID are required")
	}
	if len(recs) == 0 {
		return fmt.Errorf("no DNS records found for domain %s to sync", domain)
	}

	client := &http.Client{Timeout: 15 * time.Second}
	url := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", cfg.ZoneID)

	for _, r := range recs {
		body, _ := json.Marshal(map[string]interface{}{
			"type":    r.Type,
			"name":    r.Name,
			"content": r.Value,
			"ttl":     r.TTL,
			"proxied": r.Proxied,
		})

		req, err := http.NewRequest("POST", url, bytes.NewBuffer(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("Cloudflare API request failed for %s %s: %w", r.Type, r.Name, err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("Cloudflare API returned HTTP %d for %s %s: %s", resp.StatusCode, r.Type, r.Name, string(respBody))
		}
	}

	return nil
}
