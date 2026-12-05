package services

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TeamAccess is the per-member resource scope: which websites a team member may
// manage and how much email access (with hard limits) they are granted.
// Admins are never restricted by this record.
type TeamAccess struct {
	Username        string    `json:"username"`
	Sites           []string  `json:"sites"`              // website domain names the member may manage
	CanCreateSites  bool      `json:"can_create_sites"`   // allow member to create new websites
	MaxWebsites     int       `json:"max_websites"`       // max websites allowed for this member, 0 = unlimited
	MailEnabled     bool      `json:"mail_enabled"`       // master switch for email access
	MailDomains     []string  `json:"mail_domains"`       // mail domains the member may manage
	MaxMailboxes    int       `json:"max_mailboxes"`      // max mailboxes across assigned domains, 0 = unlimited
	MaxQuotaMB      int64     `json:"max_quota_mb"`       // max quota of a single mailbox, 0 = unlimited
	MaxTotalQuotaMB int64     `json:"max_total_quota_mb"` // max summed quota across assigned domains, 0 = unlimited
	UpdatedBy       string    `json:"updated_by,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

func (s *DBStore) initTeamAccessTable() {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS team_access (
		username TEXT PRIMARY KEY,
		sites TEXT NOT NULL DEFAULT '[]',
		can_create_sites INTEGER NOT NULL DEFAULT 0,
		max_websites INTEGER NOT NULL DEFAULT 0,
		mail_enabled INTEGER NOT NULL DEFAULT 0,
		mail_domains TEXT NOT NULL DEFAULT '[]',
		max_mailboxes INTEGER NOT NULL DEFAULT 0,
		max_quota_mb INTEGER NOT NULL DEFAULT 0,
		max_total_quota_mb INTEGER NOT NULL DEFAULT 0,
		updated_by TEXT NOT NULL DEFAULT '',
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	if err != nil {
		fmt.Printf("[WARN] team_access table: %v\n", err)
	}
	// Idempotent column migrations for existing databases
	_, _ = s.db.Exec(`ALTER TABLE team_access ADD COLUMN can_create_sites INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE team_access ADD COLUMN max_websites INTEGER NOT NULL DEFAULT 0`)
}

func normalizeList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// GetTeamAccess returns the access record for a user (an empty, deny-all record if none exists).
func (s *DBStore) GetTeamAccess(username string) TeamAccess {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ta := TeamAccess{Username: username, Sites: []string{}, MailDomains: []string{}}
	var sites, mailDomains, updatedAt string
	var canCreate, mailEnabled int
	err := s.db.QueryRow(`SELECT sites, COALESCE(can_create_sites, 0), COALESCE(max_websites, 0),
		mail_enabled, mail_domains, max_mailboxes, max_quota_mb,
		max_total_quota_mb, updated_by, COALESCE(updated_at, '') FROM team_access WHERE username = ? COLLATE NOCASE`, username).
		Scan(&sites, &canCreate, &ta.MaxWebsites, &mailEnabled, &mailDomains, &ta.MaxMailboxes, &ta.MaxQuotaMB, &ta.MaxTotalQuotaMB, &ta.UpdatedBy, &updatedAt)
	if err != nil {
		if err != sql.ErrNoRows {
			fmt.Printf("[WARN] GetTeamAccess: %v\n", err)
		}
		return ta
	}
	_ = json.Unmarshal([]byte(sites), &ta.Sites)
	_ = json.Unmarshal([]byte(mailDomains), &ta.MailDomains)
	if ta.Sites == nil {
		ta.Sites = []string{}
	}
	if ta.MailDomains == nil {
		ta.MailDomains = []string{}
	}
	ta.CanCreateSites = canCreate == 1
	ta.MailEnabled = mailEnabled == 1
	ta.UpdatedAt, _ = time.Parse("2006-01-02 15:04:05", updatedAt)
	return ta
}

// SaveTeamAccess upserts the access record for a user.
func (s *DBStore) SaveTeamAccess(ta TeamAccess) error {
	ta.Sites = normalizeList(ta.Sites)
	ta.MailDomains = normalizeList(ta.MailDomains)
	if ta.MaxWebsites < 0 || ta.MaxMailboxes < 0 || ta.MaxQuotaMB < 0 || ta.MaxTotalQuotaMB < 0 {
		return fmt.Errorf("limits must not be negative")
	}
	sitesJSON, _ := json.Marshal(ta.Sites)
	domJSON, _ := json.Marshal(ta.MailDomains)
	cc := 0
	if ta.CanCreateSites {
		cc = 1
	}
	me := 0
	if ta.MailEnabled {
		me = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO team_access
		(username, sites, can_create_sites, max_websites, mail_enabled, mail_domains, max_mailboxes, max_quota_mb, max_total_quota_mb, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, DATETIME('now'))
		ON CONFLICT(username) DO UPDATE SET sites=excluded.sites, can_create_sites=excluded.can_create_sites,
		max_websites=excluded.max_websites, mail_enabled=excluded.mail_enabled,
		mail_domains=excluded.mail_domains, max_mailboxes=excluded.max_mailboxes,
		max_quota_mb=excluded.max_quota_mb, max_total_quota_mb=excluded.max_total_quota_mb,
		updated_by=excluded.updated_by, updated_at=DATETIME('now')`,
		strings.ToLower(ta.Username), string(sitesJSON), cc, ta.MaxWebsites, me, string(domJSON),
		ta.MaxMailboxes, ta.MaxQuotaMB, ta.MaxTotalQuotaMB, ta.UpdatedBy)
	return err
}

// AddSiteToTeamAccess appends a newly created domain to a member's assigned sites list.
func (s *DBStore) AddSiteToTeamAccess(username, domain string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if username == "" || domain == "" {
		return nil
	}
	ta := s.GetTeamAccess(username)
	ta.Sites = normalizeList(append(ta.Sites, domain))
	return s.SaveTeamAccess(ta)
}

// DeleteTeamAccess removes a user's access record (called when the user is removed).
func (s *DBStore) DeleteTeamAccess(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec("DELETE FROM team_access WHERE username = ? COLLATE NOCASE", username)
}

// ListTeamAccess returns all access records keyed by lower-cased username.
func (s *DBStore) ListTeamAccess() map[string]TeamAccess {
	s.mu.RLock()
	rows, err := s.db.Query("SELECT username FROM team_access")
	if err != nil {
		s.mu.RUnlock()
		return map[string]TeamAccess{}
	}
	var names []string
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			names = append(names, n)
		}
	}
	rows.Close()
	s.mu.RUnlock()

	out := make(map[string]TeamAccess, len(names))
	for _, n := range names {
		out[strings.ToLower(n)] = s.GetTeamAccess(n)
	}
	return out
}
