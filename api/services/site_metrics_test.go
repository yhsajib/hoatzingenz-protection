package services

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSiteMetricsPersistenceAndDownsampling(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics_test.db")
	db, err := NewDBStore(dbPath)
	if err != nil {
		t.Fatalf("NewDBStore failed: %v", err)
	}
	defer db.Close()

	now := time.Now().Unix()
	domain := "example.test"

	for i := 0; i < 150; i++ {
		db.SaveSiteMetric(domain, SiteMetricPoint{
			Timestamp:     now - int64((150-i)*5),
			CPUPercent:    float64(i%20) + 1.5,
			RAMMB:         80.0 + float64(i%15),
			RAMPercent:    1.2,
			Processes:     2,
			ReqPerMin:     12.0,
			BandwidthKBps: 45.0,
			DiskMB:        64.0,
		})
	}

	raw := db.QuerySiteMetrics(domain, now-900)
	if len(raw) != 150 {
		t.Fatalf("expected 150 raw points, got %d", len(raw))
	}

	ds := downsampleMetricPoints(raw, 60)
	if len(ds) != 60 {
		t.Fatalf("expected 60 downsampled points, got %d", len(ds))
	}

	summary := computeMetricsSummary(raw)
	if summary.CPUPeak < 20.0 {
		t.Fatalf("expected CPU peak >= 20.0, got %.2f", summary.CPUPeak)
	}
	if summary.RAMPeakMB < 94.0 {
		t.Fatalf("expected RAM peak >= 94.0, got %.2f", summary.RAMPeakMB)
	}
	if summary.PeakProcesses != 2 {
		t.Fatalf("expected PeakProcesses 2, got %d", summary.PeakProcesses)
	}

	// Verify process matcher matches PHP-FPM pool cleanly
	if got := matchProcessToDomain("php-fpm: pool example.test", "0", []string{"example.test", "other.test"}); got != "example.test" {
		t.Fatalf("expected php-fpm pool match 'example.test', got %q", got)
	}
	if got := matchProcessToDomain("php-fpm: pool www", "0", []string{"example.test"}); got != "" {
		t.Fatalf("expected no match for www pool, got %q", got)
	}
	if got := matchProcessToDomain("nginx: worker process", "0", []string{"example.test"}); got != "" {
		t.Fatalf("expected no match for nginx worker, got %q", got)
	}
}
