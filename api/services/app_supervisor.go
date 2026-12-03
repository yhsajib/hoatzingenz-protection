package services

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"hoatzingenz-protection/api/models"
)

var validEntryFileRe = regexp.MustCompile(`^[a-zA-Z0-9._/\-]{1,128}$`)

type AppSupervisor struct {
	mu       sync.Mutex
	apps     map[string]*models.AppSupervisorConfig
	engine   *VHostAutomationEngine
	dataFile string
}

var globalSupervisor *AppSupervisor
var supervisorOnce sync.Once

func GetAppSupervisor(vhostEng *VHostAutomationEngine) *AppSupervisor {
	supervisorOnce.Do(func() {
		dataFile := "/var/lib/hoatzingenz/supervised_apps.json"
		if err := os.MkdirAll("/var/lib/hoatzingenz", 0700); err != nil {
			_ = os.MkdirAll("./data", 0700)
			dataFile = "./data/supervised_apps.json"
		}
		s := &AppSupervisor{
			apps:     make(map[string]*models.AppSupervisorConfig),
			engine:   vhostEng,
			dataFile: dataFile,
		}
		s.loadLocked()
		globalSupervisor = s
	})
	return globalSupervisor
}

func (s *AppSupervisor) loadLocked() {
	data, err := os.ReadFile(s.dataFile)
	if err != nil {
		return
	}
	var list []*models.AppSupervisorConfig
	if err := json.Unmarshal(data, &list); err == nil {
		for _, a := range list {
			s.apps[a.ID] = a
		}
	}
}

func (s *AppSupervisor) saveLocked() {
	list := make([]*models.AppSupervisorConfig, 0, len(s.apps))
	for _, a := range s.apps {
		list = append(list, a)
	}
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(s.dataFile, data, 0600)
	}
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func (s *AppSupervisor) startProcess(cfg *models.AppSupervisorConfig) error {
	logPath := filepath.Join(cfg.WorkDir, "app.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return fmt.Errorf("cannot open app log %s: %w", logPath, err)
	}

	var cmd *exec.Cmd
	switch cfg.AppType {
	case "nodejs":
		nodeBin, err := exec.LookPath("node")
		if err != nil {
			logFile.Close()
			return fmt.Errorf("node binary not installed on host")
		}
		cmd = exec.Command(nodeBin, cfg.EntryFile)
		cmd.Env = append(os.Environ(), fmt.Sprintf("PORT=%d", cfg.Port))
	case "python":
		gunicornBin, err := exec.LookPath("gunicorn")
		if err != nil {
			logFile.Close()
			return fmt.Errorf("gunicorn binary not installed on host")
		}
		module := strings.TrimSuffix(cfg.EntryFile, ".py")
		module = strings.ReplaceAll(module, "/", ".")
		cmd = exec.Command(gunicornBin, "--bind", fmt.Sprintf("127.0.0.1:%d", cfg.Port), module+":app")
	default:
		logFile.Close()
		return fmt.Errorf("unsupported app_type %q (expected nodejs or python)", cfg.AppType)
	}

	cmd.Dir = cfg.WorkDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return fmt.Errorf("failed to start %s process: %w", cfg.AppType, err)
	}
	cfg.ProcessID = cmd.Process.Pid
	cfg.Status = "running"

	go func(c *exec.Cmd, f *os.File, id string) {
		_ = c.Wait()
		_ = f.Close()
		s.mu.Lock()
		if a, ok := s.apps[id]; ok && a.ProcessID == c.Process.Pid {
			a.Status = "stopped"
			s.saveLocked()
		}
		s.mu.Unlock()
	}(cmd, logFile, cfg.ID)

	return nil
}

func (s *AppSupervisor) DeployApp(cfg models.AppSupervisorConfig) (*models.AppSupervisorConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !ValidDomain(cfg.Domain) {
		return nil, fmt.Errorf("valid domain name is required")
	}
	if cfg.Port < 1024 || cfg.Port > 65535 {
		return nil, fmt.Errorf("port must be between 1024 and 65535")
	}
	if !validEntryFileRe.MatchString(cfg.EntryFile) || strings.Contains(cfg.EntryFile, "..") {
		return nil, fmt.Errorf("invalid entry_file path")
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = SiteRootDir(cfg.Domain)
	}
	cleanWorkDir := filepath.Clean(cfg.WorkDir)
	if !filepath.IsAbs(cleanWorkDir) || strings.Contains(cleanWorkDir, "..") {
		return nil, fmt.Errorf("work_dir must be an absolute path")
	}
	if info, err := os.Stat(cleanWorkDir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("work_dir %s does not exist", cleanWorkDir)
	}
	cfg.WorkDir = cleanWorkDir

	cfg.ID = fmt.Sprintf("app_%d", time.Now().UnixNano())
	cfg.CreatedAt = time.Now()

	// 1. Start process directly without shell interpolation
	if err := s.startProcess(&cfg); err != nil {
		return nil, err
	}

	// 2. Generate Nginx reverse proxy config when live
	if s.engine != nil && s.engine.Live() {
		nginxConf := fmt.Sprintf(`server {
    listen 80;
    server_name %s www.%s;

    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_cache_bypass $http_upgrade;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
`, cfg.Domain, cfg.Domain, cfg.Port)

		vhostPath := filepath.Join(s.engine.NginxAvailableDir, cfg.Domain+".conf")
		if err := os.WriteFile(vhostPath, []byte(nginxConf), 0644); err == nil {
			symlinkPath := filepath.Join(s.engine.NginxEnabledDir, cfg.Domain+".conf")
			_ = os.Remove(symlinkPath)
			_ = os.Symlink(vhostPath, symlinkPath)
			_ = exec.Command("systemctl", "reload", "nginx").Run()
		}
	}

	stored := cfg
	s.apps[cfg.ID] = &stored
	s.saveLocked()
	cp := stored
	return &cp, nil
}

func (s *AppSupervisor) ListApps() []models.AppSupervisorConfig {
	s.mu.Lock()
	defer s.mu.Unlock()

	list := make([]models.AppSupervisorConfig, 0, len(s.apps))
	for _, app := range s.apps {
		if app.Status == "running" && !isProcessAlive(app.ProcessID) {
			app.Status = "stopped"
		}
		list = append(list, *app)
	}
	return list
}

func (s *AppSupervisor) StopApp(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	app, exists := s.apps[id]
	if !exists {
		return fmt.Errorf("app not found")
	}

	if app.ProcessID > 0 {
		if proc, err := os.FindProcess(app.ProcessID); err == nil {
			_ = proc.Signal(syscall.SIGTERM)
		}
	}
	app.Status = "stopped"
	app.ProcessID = 0
	s.saveLocked()
	return nil
}

func (s *AppSupervisor) RestartApp(id string) (*models.AppSupervisorConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	app, exists := s.apps[id]
	if !exists {
		return nil, fmt.Errorf("app not found")
	}

	if app.ProcessID > 0 {
		if proc, err := os.FindProcess(app.ProcessID); err == nil {
			_ = proc.Signal(syscall.SIGTERM)
		}
		app.ProcessID = 0
	}
	if err := s.startProcess(app); err != nil {
		app.Status = "stopped"
		s.saveLocked()
		return nil, err
	}
	s.saveLocked()
	cp := *app
	return &cp, nil
}
