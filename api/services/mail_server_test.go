package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDKIMTxtFile(t *testing.T) {
	bindSample := `default._domainkey	IN	TXT	( "v=DKIM1; h=sha256; k=rsa; "
	  "p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestpart1"
	  "testpart2IDAQAB" )  ; ----- DKIM key default for hoatzinlabs.com`

	got := ParseDKIMTxtFile(bindSample)
	want := "v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestpart1testpart2IDAQAB"
	if got != want {
		t.Fatalf("ParseDKIMTxtFile mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestDeriveBaseDomain(t *testing.T) {
	cases := map[string]string{
		"mail.hoatzinlabs.com": "hoatzinlabs.com",
		"mx.example.org":       "example.org",
		"hoatzinlabs.com":      "hoatzinlabs.com",
	}
	for in, want := range cases {
		if got := deriveBaseDomain(in); got != want {
			t.Errorf("deriveBaseDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHashDovecotPassword(t *testing.T) {
	if _, err := HashDovecotPassword("123"); err == nil {
		t.Fatal("expected error for short password")
	}
	hash, err := HashDovecotPassword("StrongMailPass#2026")
	if err != nil {
		t.Fatalf("HashDovecotPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "{SHA512-CRYPT}$6$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
}

func TestMailMapAndUserFileHelpers(t *testing.T) {
	dir := t.TempDir()
	vdomains := filepath.Join(dir, "vdomains")

	if err := upsertMapEntry(vdomains, "hoatzinlabs.com", "OK"); err != nil {
		t.Fatal(err)
	}
	if err := upsertMapEntry(vdomains, "hoatzinlabs.com", "OK"); err != nil {
		t.Fatal(err)
	}
	if err := upsertMapEntry(vdomains, "example.com", "OK"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(vdomains)
	if strings.Count(string(raw), "hoatzinlabs.com") != 1 {
		t.Fatalf("expected deduplicated domain entry, got:\n%s", string(raw))
	}

	if err := removeMapEntriesMatching(vdomains, func(k string) bool { return k == "hoatzinlabs.com" }); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(vdomains)
	if strings.Contains(string(raw), "hoatzinlabs.com") || !strings.Contains(string(raw), "example.com") {
		t.Fatalf("unexpected vdomains after removal:\n%s", string(raw))
	}

	usersFile := filepath.Join(dir, "users")
	if err := upsertDovecotUser(usersFile, "info@hoatzinlabs.com", "info@hoatzinlabs.com:{SHA512-CRYPT}hash1:5000:5000::/var/mail/vhosts/hoatzinlabs.com/info::"); err != nil {
		t.Fatal(err)
	}
	if err := upsertDovecotUser(usersFile, "info@hoatzinlabs.com", "info@hoatzinlabs.com:{SHA512-CRYPT}hash2:5000:5000::/var/mail/vhosts/hoatzinlabs.com/info::"); err != nil {
		t.Fatal(err)
	}
	uRaw, _ := os.ReadFile(usersFile)
	if strings.Count(string(uRaw), "info@hoatzinlabs.com:") != 1 || !strings.Contains(string(uRaw), "hash2") {
		t.Fatalf("expected password update in place, got:\n%s", string(uRaw))
	}
}

func TestMailConfigPersistence(t *testing.T) {
	dir := t.TempDir()
	mgr := &MailServerManager{ConfigPath: filepath.Join(dir, "mail_config.json")}
	err := mgr.SaveConfig(MailStackConfig{
		Configured:   true,
		MailHostname: "mail.hoatzinlabs.com",
		BaseDomain:   "hoatzinlabs.com",
		AdminEmail:   "admin@hoatzinlabs.com",
		TLSMode:      "letsencrypt",
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded := mgr.LoadConfig()
	if !loaded.Configured || loaded.MailHostname != "mail.hoatzinlabs.com" || loaded.TLSMode != "letsencrypt" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}
