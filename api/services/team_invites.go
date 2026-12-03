package services

import (
	"database/sql"
	"strings"
	"time"

	"hoatzingenz-protection/api/models"
)

func (s *DBStore) ensureTeamInvitationsTable() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS team_invitations (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash TEXT UNIQUE NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		email TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'developer',
		invited_by TEXT NOT NULL DEFAULT 'admin',
		status TEXT NOT NULL DEFAULT 'pending',
		expires_at DATETIME NOT NULL,
		accepted_at DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`)
	return err
}

func parseSQLiteTimestamp(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// CreateTeamInvitation inserts a new pending invitation.
func (s *DBStore) CreateTeamInvitation(inv models.TeamInvitation) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureTeamInvitationsTable(); err != nil {
		return 0, err
	}
	status := inv.Status
	if status == "" {
		status = "pending"
	}
	expiresStr := inv.ExpiresAt.UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO team_invitations (token_hash, name, username, email, role, invited_by, status, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		inv.TokenHash, inv.Name, inv.Username, strings.ToLower(strings.TrimSpace(inv.Email)),
		inv.Role, inv.InvitedBy, status, expiresStr,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// HasPendingInvitationForEmail returns true when an unexpired pending invitation already exists for the email.
func (s *DBStore) HasPendingInvitationForEmail(email string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureTeamInvitationsTable(); err != nil {
		return false, err
	}
	nowUTC := time.Now().UTC()
	rows, err := s.db.Query(
		`SELECT id, expires_at FROM team_invitations WHERE LOWER(email) = LOWER(?) AND status = 'pending'`,
		strings.TrimSpace(email),
	)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	var expiredIDs []int64
	activeFound := false
	for rows.Next() {
		var id int64
		var expStr string
		if err := rows.Scan(&id, &expStr); err == nil {
			exp := parseSQLiteTimestamp(expStr)
			if !exp.IsZero() && nowUTC.After(exp) {
				expiredIDs = append(expiredIDs, id)
			} else {
				activeFound = true
			}
		}
	}
	for _, id := range expiredIDs {
		_, _ = s.db.Exec(`UPDATE team_invitations SET status = 'expired' WHERE id = ? AND status = 'pending'`, id)
	}
	return activeFound, nil
}

// ListTeamInvitations returns all pending and expired (unaccepted, unrevoked) invitations ordered newest first.
func (s *DBStore) ListTeamInvitations() ([]models.TeamInvitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureTeamInvitationsTable(); err != nil {
		return nil, err
	}

	rows, err := s.db.Query(
		`SELECT id, token_hash, name, username, email, role, invited_by, status, expires_at, COALESCE(accepted_at, ''), created_at
		 FROM team_invitations
		 WHERE status IN ('pending', 'expired')
		 ORDER BY id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nowUTC := time.Now().UTC()
	var expiredIDs []int64
	list := make([]models.TeamInvitation, 0)
	for rows.Next() {
		var inv models.TeamInvitation
		var expStr, accStr, createdStr string
		if err := rows.Scan(
			&inv.ID, &inv.TokenHash, &inv.Name, &inv.Username, &inv.Email,
			&inv.Role, &inv.InvitedBy, &inv.Status, &expStr, &accStr, &createdStr,
		); err != nil {
			continue
		}
		inv.ExpiresAt = parseSQLiteTimestamp(expStr)
		inv.AcceptedAt = parseSQLiteTimestamp(accStr)
		inv.CreatedAt = parseSQLiteTimestamp(createdStr)
		if inv.Status == "pending" && !inv.ExpiresAt.IsZero() && nowUTC.After(inv.ExpiresAt) {
			inv.Status = "expired"
			expiredIDs = append(expiredIDs, inv.ID)
		}
		list = append(list, inv)
	}
	for _, id := range expiredIDs {
		_, _ = s.db.Exec(`UPDATE team_invitations SET status = 'expired' WHERE id = ? AND status = 'pending'`, id)
	}
	return list, nil
}

// GetTeamInvitationByTokenHash retrieves an invitation by SHA-256 token hash.
func (s *DBStore) GetTeamInvitationByTokenHash(tokenHash string) (*models.TeamInvitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var inv models.TeamInvitation
	var expStr, accStr, createdStr string
	err := s.db.QueryRow(
		`SELECT id, token_hash, name, username, email, role, invited_by, status, expires_at, COALESCE(accepted_at, ''), created_at
		 FROM team_invitations WHERE token_hash = ?`,
		tokenHash,
	).Scan(
		&inv.ID, &inv.TokenHash, &inv.Name, &inv.Username, &inv.Email,
		&inv.Role, &inv.InvitedBy, &inv.Status, &expStr, &accStr, &createdStr,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	inv.ExpiresAt = parseSQLiteTimestamp(expStr)
	inv.AcceptedAt = parseSQLiteTimestamp(accStr)
	inv.CreatedAt = parseSQLiteTimestamp(createdStr)
	if inv.Status == "pending" && !inv.ExpiresAt.IsZero() && time.Now().UTC().After(inv.ExpiresAt) {
		inv.Status = "expired"
	}
	return &inv, nil
}

// GetTeamInvitationByID retrieves an invitation by primary ID.
func (s *DBStore) GetTeamInvitationByID(id int64) (*models.TeamInvitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var inv models.TeamInvitation
	var expStr, accStr, createdStr string
	err := s.db.QueryRow(
		`SELECT id, token_hash, name, username, email, role, invited_by, status, expires_at, COALESCE(accepted_at, ''), created_at
		 FROM team_invitations WHERE id = ?`,
		id,
	).Scan(
		&inv.ID, &inv.TokenHash, &inv.Name, &inv.Username, &inv.Email,
		&inv.Role, &inv.InvitedBy, &inv.Status, &expStr, &accStr, &createdStr,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	inv.ExpiresAt = parseSQLiteTimestamp(expStr)
	inv.AcceptedAt = parseSQLiteTimestamp(accStr)
	inv.CreatedAt = parseSQLiteTimestamp(createdStr)
	return &inv, nil
}

// RefreshTeamInvitation rotates the token hash, resets status to pending, and extends expiry.
func (s *DBStore) RefreshTeamInvitation(id int64, newTokenHash string, newExpiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureTeamInvitationsTable(); err != nil {
		return err
	}
	_, err := s.db.Exec(
		`UPDATE team_invitations SET token_hash = ?, status = 'pending', expires_at = ? WHERE id = ? AND status IN ('pending', 'expired')`,
		newTokenHash, newExpiresAt.UTC().Format(time.RFC3339), id,
	)
	return err
}

// MarkTeamInvitationAccepted marks a pending invitation as accepted.
func (s *DBStore) MarkTeamInvitationAccepted(id int64, finalUsername string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureTeamInvitationsTable(); err != nil {
		return err
	}
	_, err := s.db.Exec(
		`UPDATE team_invitations SET status = 'accepted', username = ?, accepted_at = CURRENT_TIMESTAMP WHERE id = ?`,
		finalUsername, id,
	)
	return err
}

// RevokeTeamInvitation marks an invitation as revoked and removes it from active pending invites.
func (s *DBStore) RevokeTeamInvitation(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureTeamInvitationsTable(); err != nil {
		return err
	}
	_, err := s.db.Exec(
		`UPDATE team_invitations SET status = 'revoked' WHERE id = ? AND status IN ('pending', 'expired')`,
		id,
	)
	return err
}
