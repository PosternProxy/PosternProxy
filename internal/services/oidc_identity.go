package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/posternproxy/posternproxy/internal/models"
)

type UserIdentity struct {
	ID      int64  `json:"id"`
	UserID  int64  `json:"user_id"`
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

func allowedOIDCEmail(email, domains string) bool {
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email {
		return false
	}
	if strings.TrimSpace(domains) == "" {
		return true
	}
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return false
	}
	for _, allowed := range strings.Split(domains, ",") {
		if strings.EqualFold(domain, strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}

func (s *OIDCService) resolveIdentity(ctx context.Context, c *OIDCConfig, issuer, subject string, claims map[string]json.RawMessage, ip string) (*models.User, error) {
	role := mappedOIDCRole(c, claims)
	if role == "" {
		return nil, oidcDenial("no_role_mapping")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id int64
	var storedRole string
	var active bool
	err = tx.QueryRowContext(ctx, `SELECT u.id,u.role,u.is_active FROM user_identities i JOIN users u ON u.id=i.user_id WHERE i.issuer=? AND i.subject=?`, issuer, subject).Scan(&id, &storedRole, &active)
	if errors.Is(err, sql.ErrNoRows) {
		id, err = s.provisionIdentity(ctx, tx, c, issuer, subject, role, claims)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		if !active {
			return nil, oidcDenial("inactive")
		}
		if storedRole != role {
			if err = refuseLastAdminDemotion(ctx, tx, id, storedRole, role); err != nil {
				return nil, err
			}
			if _, err = tx.ExecContext(ctx, `UPDATE users SET role=?,updated_at=datetime('now') WHERE id=? AND role<>?`, role, id, role); err != nil {
				return nil, err
			}
			details, err := json.Marshal(map[string]string{"before": storedRole, "after": role})
			if err != nil {
				return nil, err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(user_id,action,resource_type,resource_id,details,ip_address) VALUES(?,'role_sync','user',?,?,?)`, id, id, string(details), ip); err != nil {
				return nil, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE user_identities SET last_login=datetime('now') WHERE issuer=? AND subject=?`, issuer, subject); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	user, err := s.users.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrOIDCInvalid
	}
	if err = s.db.QueryRowContext(ctx, `SELECT id FROM user_identities WHERE user_id=? AND issuer=? AND subject=?`, id, issuer, subject).Scan(&user.OIDCIdentityID); err != nil {
		return nil, ErrOIDCInvalid
	}
	return user, nil
}

// refuseLastAdminDemotion stops an identity provider from leaving the
// installation without an active admin. The sign-in is denied and the stored
// role is kept, so the provider-side change cannot lock everyone out.
func refuseLastAdminDemotion(ctx context.Context, tx *sql.Tx, id int64, from, to string) error {
	if from != "admin" || to == "admin" {
		return nil
	}
	var others int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role='admin' AND is_active=1 AND id<>?`, id).Scan(&others); err != nil {
		return err
	}
	if others == 0 {
		return oidcDenial("last_admin")
	}
	return nil
}

type OIDCIdentityConflict struct{ Issuer, Subject string }

func (e *OIDCIdentityConflict) Error() string { return "OIDC sign-in denied: email_in_use" }
func (e *OIDCIdentityConflict) Unwrap() error { return ErrOIDCDenied }

func (s *OIDCService) Link(ctx context.Context, id int64, issuer, subject string) (int64, error) {
	c, err := s.Config(ctx)
	if err != nil {
		return 0, err
	}
	if issuer != c.IssuerURL || !s.validURL(issuer) || strings.TrimSpace(subject) == "" || len(subject) > 2048 {
		return 0, fmt.Errorf("use the configured issuer and a nonempty subject")
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO user_identities(user_id,issuer,subject) VALUES(?,?,?)`, id, issuer, subject)
	if err != nil {
		return 0, fmt.Errorf("identity already linked or user does not exist")
	}
	return result.LastInsertId()
}

func (s *OIDCService) Unlink(ctx context.Context, userID, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A provider-only user must keep an identity to avoid an unrecoverable account.
	var source string
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT auth_source,(SELECT count(*) FROM user_identities WHERE user_id=users.id) FROM users WHERE id=?`, userID).Scan(&source, &count); err != nil {
		return err
	}
	if source == "oidc" && count <= 1 {
		return fmt.Errorf("cannot remove the last identity of an OIDC account")
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM user_identities WHERE id=? AND user_id=?`, id, userID)
	if err != nil {
		return err
	}
	if err = oneMFAChange(result); err != nil {
		return fmt.Errorf("identity not found")
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id=? AND auth_method='oidc'`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *OIDCService) Identities(ctx context.Context, id int64) ([]UserIdentity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,user_id,issuer,subject FROM user_identities WHERE user_id=? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	identities := []UserIdentity{}
	for rows.Next() {
		var identity UserIdentity
		if err = rows.Scan(&identity.ID, &identity.UserID, &identity.Issuer, &identity.Subject); err != nil {
			return nil, err
		}
		identities = append(identities, identity)
	}
	return identities, rows.Err()
}

func (s *OIDCService) provisionIdentity(ctx context.Context, tx *sql.Tx, c *OIDCConfig, issuer, subject, role string, claims map[string]json.RawMessage) (int64, error) {
	if !c.AutoProvision {
		return 0, oidcDenial("not_provisioned")
	}
	var email, name string
	var err error
	if json.Unmarshal(claims[c.EmailClaim], &email) != nil || !allowedOIDCEmail(email, c.AllowedEmailDomains) {
		return 0, oidcDenial("email_domain")
	}
	if rawName, ok := claims["name"]; ok {
		if err = json.Unmarshal(rawName, &name); err != nil {
			name = ""
		}
	}
	if len(email) > 254 || len(name) > 255 || len(subject) > 2048 {
		return 0, ErrOIDCInvalid
	}
	var existing int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE lower(email)=lower(?)`, email).Scan(&existing); err != nil {
		return 0, err
	}
	if existing != 0 {
		return 0, &OIDCIdentityConflict{Issuer: issuer, Subject: subject}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO users(email,name,password_hash,role,auth_source) VALUES(?,?,'!oidc',?,'oidc')`, email, name, role)
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO user_identities(user_id,issuer,subject) VALUES(?,?,?)`, id, issuer, subject); err != nil {
		return 0, err
	}
	return id, nil
}
