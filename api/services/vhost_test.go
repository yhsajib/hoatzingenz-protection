package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hoatzingenz-protection/api/models"
)

func TestVHostAutomationEngine(t *testing.T) {
	tempDir := t.TempDir()
	availDir := filepath.Join(tempDir, "sites-available")
	enabledDir := filepath.Join(tempDir, "sites-enabled")
	fpmDir := filepath.Join(tempDir, "fpm-pools")

	_ = os.MkdirAll(availDir, 0755)
	_ = os.MkdirAll(enabledDir, 0755)
	_ = os.MkdirAll(fpmDir, 0755)

	engine := NewVHostAutomationEngine(availDir, enabledDir, fpmDir)
	engine.DryRun = false // Test actual writing in temp directory

	site := models.Website{
		DomainName:   "example.org",
		DocumentRoot: filepath.Join(tempDir, "example.org"),
		PHPVersion:   "8.3",
		SiteType:     "wordpress",
		SSLEnabled:   true,
	}

	err := engine.ProvisionWebsite(site)
	if err != nil {
		t.Fatalf("Failed to provision website: %v", err)
	}

	// Verify Nginx Available file
	vhostPath := filepath.Join(availDir, "example.org.conf")
	content, err := os.ReadFile(vhostPath)
	if err != nil {
		t.Fatalf("VHost file was not created: %v", err)
	}

	if !strings.Contains(string(content), "server_name example.org www.example.org;") {
		t.Errorf("VHost content missing server_name")
	}
	if !strings.Contains(string(content), "fastcgi_pass unix:/run/php/php8.3-fpm-example.org.sock;") {
		t.Errorf("VHost content missing FPM socket definition")
	}

	// Verify FPM Pool file
	fpmPath := filepath.Join(fpmDir, "example.org.conf")
	fpmContent, err := os.ReadFile(fpmPath)
	if err != nil {
		t.Fatalf("FPM pool file was not created: %v", err)
	}
	if !strings.Contains(string(fpmContent), "[example.org]") {
		t.Errorf("FPM pool content missing pool header")
	}

	// Test Deprovision
	err = engine.DeprovisionWebsite("example.org")
	if err != nil {
		t.Fatalf("Failed to deprovision website: %v", err)
	}

	if _, err := os.Stat(vhostPath); !os.IsNotExist(err) {
		t.Errorf("VHost file was not removed during deprovision")
	}
}

func TestLaravelEnvDatabaseSelection(t *testing.T) {
	v := &VHostAutomationEngine{DryRun: true}

	// 1. PostgreSQL
	pgEnv := v.GenerateEnvConfig(models.Website{
		DomainName: "api.test",
		SiteType:   "laravel",
		SiteTitle:  "API",
		DBEngine:   "pgsql",
		DBHost:     "127.0.0.1",
		DBName:     "lrv_api",
		DBUser:     "lrv_user",
		DBPass:     "secret123",
	})
	if !strings.Contains(pgEnv, "DB_CONNECTION=pgsql") || !strings.Contains(pgEnv, "DB_PORT=5432") {
		t.Fatalf("expected pgsql connection & port 5432 in .env, got:\n%s", pgEnv)
	}

	// 2. SQLite
	sqliteEnv := v.GenerateEnvConfig(models.Website{
		DomainName:   "lite.test",
		DocumentRoot: "/var/www/html/lite.test",
		SiteType:     "laravel",
		DBEngine:     "sqlite",
	})
	if !strings.Contains(sqliteEnv, "DB_CONNECTION=sqlite") || !strings.Contains(sqliteEnv, "DB_DATABASE=/var/www/html/lite.test/database/database.sqlite") {
		t.Fatalf("expected sqlite .env config, got:\n%s", sqliteEnv)
	}

	// 3. None
	noneEnv := v.GenerateEnvConfig(models.Website{
		DomainName: "stateless.test",
		SiteType:   "laravel",
		DBMode:     "none",
	})
	if !strings.Contains(noneEnv, "# DB_CONNECTION=mysql") {
		t.Fatalf("expected commented DB_CONNECTION for none mode, got:\n%s", noneEnv)
	}
}

func TestValidDomain(t *testing.T) {
	valid := []string{
		"example.com",
		"sub.example.co.uk",
		"my-site.io",
		"app.local",
		"laravel-api.test",
		"a.co",
		"xn--d1acufc.xn--p1ai",
	}
	for _, d := range valid {
		if !ValidDomain(d) {
			t.Errorf("expected ValidDomain(%q) to be true", d)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"singlelabel",
		"192.168.1.1",
		"foo.123",
		"foo.c",
		"foo..bar.com",
		".example.com",
		"example.com.",
		"-bad.com",
		"bad-.com",
		"foo.-bar.com",
		"foo.bar-.com",
		"my_site.com",
		"https://example.com",
		"example.com/path",
		"example.com:8080",
		"has space.com",
	}
	for _, d := range invalid {
		if ValidDomain(d) {
			t.Errorf("expected ValidDomain(%q) to be false", d)
		}
	}
}
