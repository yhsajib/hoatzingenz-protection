package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"hoatzingenz-protection/api/models"
)

type NotificationService struct {
	mu       sync.Mutex
	config   models.NotificationConfig
	dataFile string
}

var globalNotifier *NotificationService
var notifierOnce sync.Once

func GetNotificationService() *NotificationService {
	notifierOnce.Do(func() {
		dataFile := "/var/lib/hoatzingenz/notifications.json"
		if err := os.MkdirAll("/var/lib/hoatzingenz", 0700); err != nil {
			_ = os.MkdirAll("./data", 0700)
			dataFile = "./data/notifications.json"
		}
		n := &NotificationService{
			config: models.NotificationConfig{
				AlertOnFail2Ban: true,
				AlertOnAutoHeal: true,
				AlertOnBackup:   true,
			},
			dataFile: dataFile,
		}
		if data, err := os.ReadFile(dataFile); err == nil {
			_ = json.Unmarshal(data, &n.config)
		}
		globalNotifier = n
	})
	return globalNotifier
}

func (n *NotificationService) UpdateConfig(cfg models.NotificationConfig) error {
	if cfg.SlackWebhookURL != "" {
		u, err := url.Parse(cfg.SlackWebhookURL)
		if err != nil || u.Scheme != "https" || !strings.HasSuffix(strings.ToLower(u.Hostname()), "slack.com") {
			return fmt.Errorf("slack_webhook_url must be a valid https://*.slack.com URL")
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.config = cfg
	if data, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		_ = os.WriteFile(n.dataFile, data, 0600)
	}
	return nil
}

func (n *NotificationService) GetConfig() models.NotificationConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.config
}

func (n *NotificationService) SendAlert(subject string, message string) error {
	n.mu.Lock()
	cfg := n.config
	n.mu.Unlock()

	fullMessage := fmt.Sprintf("[%s] %s\n%s", time.Now().Format("2006-01-02 15:04:05"), subject, message)
	client := &http.Client{Timeout: 10 * time.Second}
	var errs []string
	sent := false

	// Telegram Bot Alert
	if cfg.TelegramEnabled && cfg.TelegramToken != "" && cfg.TelegramChatID != "" {
		sent = true
		tgURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", cfg.TelegramToken)
		body, _ := json.Marshal(map[string]string{
			"chat_id": cfg.TelegramChatID,
			"text":    fullMessage,
		})
		resp, err := client.Post(tgURL, "application/json", bytes.NewBuffer(body))
		if err != nil {
			errs = append(errs, fmt.Sprintf("telegram: %v", err))
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				errs = append(errs, fmt.Sprintf("telegram returned HTTP %d", resp.StatusCode))
			}
		}
	}

	// Slack Webhook Alert
	if cfg.SlackEnabled && cfg.SlackWebhookURL != "" {
		sent = true
		body, _ := json.Marshal(map[string]string{
			"text": fullMessage,
		})
		resp, err := client.Post(cfg.SlackWebhookURL, "application/json", bytes.NewBuffer(body))
		if err != nil {
			errs = append(errs, fmt.Sprintf("slack: %v", err))
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				errs = append(errs, fmt.Sprintf("slack returned HTTP %d", resp.StatusCode))
			}
		}
	}

	if !sent {
		return fmt.Errorf("no notification channels are enabled and configured")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}
