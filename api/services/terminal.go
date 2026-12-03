package services

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func ExecuteTerminalCommand(domain string, cmdStr string) (string, string, error) {
	if !ValidDomain(domain) {
		return "", "", fmt.Errorf("invalid domain name")
	}
	docRoot := SiteRootDir(domain)
	if _, err := os.Stat(docRoot); os.IsNotExist(err) {
		localFallback := filepath.Join("./data/sites", domain)
		if _, err2 := os.Stat(localFallback); err2 == nil {
			docRoot = localFallback
		} else {
			return "", "", fmt.Errorf("directory for domain %s not found", domain)
		}
	}

	cmdStr = strings.TrimSpace(cmdStr)
	if cmdStr == "" {
		return "", docRoot, nil
	}

	dangerous := []string{"rm -rf /", "rm -rf /*", "mkfs", "dd if=", ":(){ :|:& };:", "shutdown", "reboot", "init 0"}
	for _, d := range dangerous {
		if strings.Contains(cmdStr, d) {
			return "Security Violation: Dangerous destructive system command blocked.", docRoot, fmt.Errorf("command blocked by security policy")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "bash", "-c", cmdStr)
	cmd.Dir = docRoot

	outBytes, err := cmd.CombinedOutput()
	output := RedactSecrets(string(outBytes))

	if ctx.Err() == context.DeadlineExceeded {
		return output + "\n[Command timed out after 30s]", docRoot, fmt.Errorf("command timed out")
	}
	if err != nil && output == "" {
		output = err.Error()
	}

	return output, docRoot, nil
}
