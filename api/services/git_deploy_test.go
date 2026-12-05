package services

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"hoatzingenz-protection/api/models"
)

func TestGitValidators(t *testing.T) {
	validURLs := []string{
		"https://github.com/laravel/laravel.git",
		"https://gitlab.com/org/app",
		"git@github.com:org/private-laravel.git",
		"ssh://git@bitbucket.org/org/repo.git",
	}
	for _, u := range validURLs {
		if err := ValidateGitRepoURL(u); err != nil {
			t.Errorf("expected valid URL %q, got error: %v", u, err)
		}
	}

	invalidURLs := []string{
		"",
		"file:///etc/passwd",
		"--upload-pack=evil",
		"https://github.com/org/repo.git; rm -rf /",
		"/local/path/repo",
	}
	for _, u := range invalidURLs {
		if err := ValidateGitRepoURL(u); err == nil {
			t.Errorf("expected invalid URL %q to fail validation", u)
		}
	}

	if err := ValidateGitBranch("main"); err != nil {
		t.Errorf("valid branch main failed: %v", err)
	}
	if err := ValidateGitBranch("feature/git-deploy"); err != nil {
		t.Errorf("valid branch feature/git-deploy failed: %v", err)
	}
	if err := ValidateGitBranch("-evil"); err == nil {
		t.Errorf("expected leading dash branch to fail")
	}
	if err := ValidateGitBranch("a..b"); err == nil {
		t.Errorf("expected traversal branch to fail")
	}
	if err := ValidateSubdirectory("../etc"); err == nil {
		t.Errorf("expected traversal subdirectory to fail")
	}
	if err := ValidateSubdirectory("backend/laravel"); err != nil {
		t.Errorf("expected valid subdirectory to pass: %v", err)
	}
}

func TestWebhookSignatureAndBranchExtraction(t *testing.T) {
	secret := "whsec_test12345"
	payload := []byte(`{"ref":"refs/heads/production","after":"abc123"}`)

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	ghSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if !VerifyGitWebhookSignature(secret, payload, ghSig, "", "") {
		t.Fatalf("expected GitHub HMAC-SHA256 signature to verify")
	}
	if VerifyGitWebhookSignature(secret, payload, "sha256=deadbeef", "", "") {
		t.Fatalf("expected wrong GitHub HMAC signature to fail")
	}
	if !VerifyGitWebhookSignature(secret, payload, "", secret, "") {
		t.Fatalf("expected GitLab token to verify")
	}
	if !VerifyGitWebhookSignature(secret, payload, "", "", secret) {
		t.Fatalf("expected generic secret to verify")
	}
	if b := ExtractWebhookBranch(payload); b != "production" {
		t.Fatalf("expected branch 'production', got %q", b)
	}
}

func TestFIMDeployWindow(t *testing.T) {
	domain := "deploy-window-test.example"
	root := "/var/www/html/" + domain
	StartDeployWindow(domain, root, 1*time.Minute)
	defer EndDeployWindow(domain)

	if ok, d := IsPathInDeployWindow(root + "/vendor/autoload.php"); !ok || d != domain {
		t.Fatalf("expected path inside deploy window to match, got ok=%v domain=%q", ok, d)
	}
	if ok, _ := IsPathInDeployWindow("/var/www/html/other-site.com/index.php"); ok {
		t.Fatalf("expected other site path NOT to match deploy window")
	}
}

func TestGitStorePersistenceSQLite(t *testing.T) {
	tmp := t.TempDir()
	dbStore, err := NewDBStore(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatalf("NewDBStore failed: %v", err)
	}

	cfg := models.GitDeploymentConfig{
		WebsiteID:     1,
		DomainName:    "laravel-git.test",
		RepoURL:       "https://github.com/org/laravel-app.git",
		Branch:        "main",
		AuthType:      "token",
		AccessToken:   "ghp_secret_token",
		ZeroDowntime:  true,
		KeepReleases:  3,
		AutoDeploy:    true,
		WebhookSecret: "whsec_abc",
		RunMigrations: true,
		RunNpmBuild:   true,
		RunOptimize:   true,
	}
	saved, err := dbStore.SaveGitConfig(cfg)
	if err != nil {
		t.Fatalf("SaveGitConfig failed: %v", err)
	}
	if saved.DomainName != "laravel-git.test" || !saved.ZeroDowntime || !saved.HasAccessToken {
		t.Fatalf("unexpected saved config: %+v", saved)
	}

	got, err := dbStore.GetGitConfig("laravel-git.test")
	if err != nil {
		t.Fatalf("GetGitConfig failed: %v", err)
	}
	if got.RepoURL != cfg.RepoURL || got.AccessToken != "ghp_secret_token" || got.KeepReleases != 3 {
		t.Fatalf("unexpected fetched config: %+v", got)
	}

	rec, err := dbStore.CreateDeploymentRecord(models.GitDeploymentRecord{
		WebsiteID:  1,
		DomainName: "laravel-git.test",
		Trigger:    "manual",
		Branch:     "main",
		Status:     "running",
	})
	if err != nil || rec.ID <= 0 {
		t.Fatalf("CreateDeploymentRecord failed: id=%d err=%v", rec.ID, err)
	}

	rec.Status = "success"
	rec.CommitHash = "a1b2c3d"
	rec.LogOutput = "Deployed!"
	if err := dbStore.UpdateDeploymentRecord(rec); err != nil {
		t.Fatalf("UpdateDeploymentRecord failed: %v", err)
	}

	hist := dbStore.GetDeploymentHistory("laravel-git.test", 10)
	if len(hist) != 1 || hist[0].CommitHash != "a1b2c3d" || hist[0].Status != "success" {
		t.Fatalf("unexpected deployment history: %+v", hist)
	}
}

func TestZeroDowntimeReleaseAndRollback(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	tmp := t.TempDir()
	webRoot := filepath.Join(tmp, "www")
	t.Setenv("HZ_WEB_ROOT", webRoot)

	// Create two fake release directories and test ListReleases + RollbackRelease
	domain := "zdt-laravel.test"
	siteRoot := SiteRootDir(domain)
	rel1 := filepath.Join(siteRoot, "releases", "20261205_100000")
	rel2 := filepath.Join(siteRoot, "releases", "20261205_110000")
	if err := os.MkdirAll(filepath.Join(rel1, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rel2, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel2, filepath.Join(siteRoot, "current")); err != nil {
		t.Fatal(err)
	}

	memStore := NewMemoryStore()
	eng := NewGitDeployEngine(nil, memStore)

	releases := eng.ListReleases(domain)
	if len(releases) != 2 {
		t.Fatalf("expected 2 releases, got %d", len(releases))
	}
	if releases[0].ReleaseID != "20261205_110000" || !releases[0].IsCurrent {
		t.Fatalf("expected 20261205_110000 to be current, got %+v", releases[0])
	}

	site := models.Website{ID: 1, DomainName: domain, PHPVersion: "8.3", SiteType: "laravel"}
	cfg := models.GitDeploymentConfig{WebsiteID: 1, DomainName: domain, Branch: "main", ZeroDowntime: true}
	_, _ = memStore.SaveGitConfig(cfg)

	rec, err := eng.RollbackRelease(site, cfg, "20261205_100000")
	if err != nil {
		t.Fatalf("RollbackRelease failed: %v", err)
	}
	if rec.Status != "rolled_back" || rec.ReleaseID != "20261205_100000" {
		t.Fatalf("unexpected rollback record: %+v", rec)
	}

	target, err := os.Readlink(filepath.Join(siteRoot, "current"))
	if err != nil || target != rel1 {
		t.Fatalf("expected current symlink -> %s, got %s (err=%v)", rel1, target, err)
	}
}
