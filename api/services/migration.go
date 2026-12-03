package services

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"hoatzingenz-protection/api/models"
)

var (
	validHostRe = regexp.MustCompile(`^[a-zA-Z0-9.\-:]{1,253}$`)
	validUserRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

type MigrationService struct {
	mu   sync.Mutex
	jobs map[string]*models.MigrationJob
}

var globalMigration *MigrationService
var migrationOnce sync.Once

func GetMigrationService() *MigrationService {
	migrationOnce.Do(func() {
		globalMigration = &MigrationService{
			jobs: make(map[string]*models.MigrationJob),
		}
	})
	return globalMigration
}

func validateSSHParams(host string, port int, user string) (string, int, string, error) {
	host = strings.TrimSpace(host)
	user = strings.TrimSpace(user)
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return "", 0, "", fmt.Errorf("invalid SSH port: %d", port)
	}
	if !validHostRe.MatchString(host) || strings.HasPrefix(host, "-") {
		return "", 0, "", fmt.Errorf("invalid remote host")
	}
	if !validUserRe.MatchString(user) || strings.HasPrefix(user, "-") {
		return "", 0, "", fmt.Errorf("invalid remote SSH user")
	}
	return host, port, user, nil
}

func (m *MigrationService) TestSSHConnection(host string, port int, user string) error {
	host, port, user, err := validateSSHParams(host, port, user)
	if err != nil {
		return err
	}

	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("ssh client not installed on server")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, sshBin,
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "StrictHostKeyChecking=accept-new",
		"-p", fmt.Sprintf("%d", port),
		fmt.Sprintf("%s@%s", user, host),
		"echo", "hz_ssh_ok",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("SSH authentication/connection failed to %s@%s:%d: %s", user, host, port, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *MigrationService) appendLog(id, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[id]; ok {
		j.ProgressLog = append(j.ProgressLog, fmt.Sprintf("[%s] %s", time.Now().Format(time.RFC3339), msg))
	}
}

func (m *MigrationService) setStatus(id, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[id]; ok {
		j.Status = status
	}
}

func (m *MigrationService) StartMigration(job models.MigrationJob) (*models.MigrationJob, error) {
	host, port, user, err := validateSSHParams(job.RemoteHost, job.RemotePort, job.RemoteUser)
	if err != nil {
		return nil, err
	}
	job.RemoteHost = host
	job.RemotePort = port
	job.RemoteUser = user

	job.ID = fmt.Sprintf("mig_%d", time.Now().UnixNano())
	job.Status = "in_progress"
	job.StartedAt = time.Now()
	job.ProgressLog = []string{
		fmt.Sprintf("[%s] Starting live SSH migration from %s@%s:%d...", time.Now().Format(time.RFC3339), user, host, port),
	}

	stored := job
	m.mu.Lock()
	m.jobs[job.ID] = &stored
	m.mu.Unlock()

	go func(id, host string, port int, user string, transferSites, transferDBs bool) {
		if err := m.TestSSHConnection(host, port, user); err != nil {
			m.appendLog(id, "ERROR: "+err.Error())
			m.setStatus(id, "failed")
			return
		}
		m.appendLog(id, "SSH key authentication verified.")

		sshCmd := fmt.Sprintf("ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -p %d", port)
		targetBase := "/var/lib/hoatzingenz/migrations/" + id
		if err := os.MkdirAll(targetBase, 0750); err != nil {
			m.appendLog(id, "ERROR: Failed to create migration staging dir: "+err.Error())
			m.setStatus(id, "failed")
			return
		}

		if transferSites {
			rsyncBin, err := exec.LookPath("rsync")
			if err != nil {
				m.appendLog(id, "ERROR: rsync is not installed on this host")
				m.setStatus(id, "failed")
				return
			}
			m.appendLog(id, "Syncing /var/www/html/ from remote host via rsync over SSH...")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			cmd := exec.CommandContext(ctx, rsyncBin, "-az", "-e", sshCmd, fmt.Sprintf("%s@%s:/var/www/html/", user, host), targetBase+"/www/")
			out, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				m.appendLog(id, fmt.Sprintf("ERROR: Site rsync failed: %v (%s)", err, strings.TrimSpace(string(out))))
				m.setStatus(id, "failed")
				return
			}
			m.appendLog(id, "Remote web files synced to "+targetBase+"/www/")
		}

		if transferDBs {
			sshBin, err := exec.LookPath("ssh")
			if err != nil {
				m.appendLog(id, "ERROR: ssh client not installed")
				m.setStatus(id, "failed")
				return
			}
			m.appendLog(id, "Dumping remote MySQL/MariaDB databases via SSH...")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			cmd := exec.CommandContext(ctx, sshBin,
				"-o", "BatchMode=yes",
				"-o", "StrictHostKeyChecking=accept-new",
				"-p", fmt.Sprintf("%d", port),
				fmt.Sprintf("%s@%s", user, host),
				"mysqldump --all-databases --single-transaction --quick",
			)
			dumpFile, err := os.OpenFile(targetBase+"/all_databases.sql", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
			if err != nil {
				cancel()
				m.appendLog(id, "ERROR: Cannot create dump file: "+err.Error())
				m.setStatus(id, "failed")
				return
			}
			var stderrBuf bytes.Buffer
			cmd.Stdout = dumpFile
			cmd.Stderr = &stderrBuf
			err = cmd.Run()
			dumpFile.Close()
			cancel()
			if err != nil {
				m.appendLog(id, fmt.Sprintf("ERROR: Remote database dump failed: %v (%s)", err, strings.TrimSpace(stderrBuf.String())))
				m.setStatus(id, "failed")
				return
			}
			m.appendLog(id, "Remote databases exported to "+targetBase+"/all_databases.sql")
		}

		m.appendLog(id, "Migration completed successfully. Staged files are in "+targetBase)
		m.setStatus(id, "completed")
	}(job.ID, host, port, user, job.TransferSites, job.TransferDBs)

	res := job
	return &res, nil
}

func (m *MigrationService) GetJob(id string) (*models.MigrationJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	job, exists := m.jobs[id]
	if !exists {
		return nil, fmt.Errorf("job not found")
	}
	cp := *job
	cp.ProgressLog = append([]string(nil), job.ProgressLog...)
	return &cp, nil
}

func (m *MigrationService) ListJobs() []models.MigrationJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]models.MigrationJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		cp := *j
		cp.ProgressLog = append([]string(nil), j.ProgressLog...)
		out = append(out, cp)
	}
	return out
}
