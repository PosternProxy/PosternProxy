package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// oidcVerifiedEmail returns the identity's email when the provider vouches for
// it. Entra ID omits email_verified and its email claim is editable, so it is
// trusted only with the optional xms_edov claim.
func oidcVerifiedEmail(claims map[string]json.RawMessage) (string, bool) {
	var email string
	if json.Unmarshal(claims["email"], &email) != nil || email == "" {
		return "", false
	}
	return email, oidcClaimTrue(claims["email_verified"]) || oidcClaimTrue(claims["xms_edov"])
}

func oidcClaimTrue(raw json.RawMessage) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	case float64:
		return v == 1
	default:
		return false
	}
}

// linkByVerifiedEmail attaches a new identity to the existing account with the
// same email. It reports false when no account has that email, so the caller
// can provision one instead.
func (s *OIDCService) linkByVerifiedEmail(ctx context.Context, tx *sql.Tx, c *OIDCConfig, issuer, subject string, claims map[string]json.RawMessage, ip string) (int64, bool, error) {
	email, verified := oidcVerifiedEmail(claims)
	if email == "" {
		return 0, false, nil
	}
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE lower(email)=lower(?)`, email).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !verified {
		return 0, false, &OIDCIdentityConflict{Issuer: issuer, Subject: subject, Reason: "email_unverified"}
	}
	if !allowedOIDCEmail(email, c.AllowedEmailDomains) {
		return 0, false, oidcDenial("email_domain")
	}
	// A second identity from the same provider for one account would let a
	// re-created or renamed provider user take the account over.
	var linked int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM user_identities WHERE user_id=? AND issuer=?`, id, issuer).Scan(&linked); err != nil {
		return 0, false, err
	}
	if linked != 0 {
		return 0, false, &OIDCIdentityConflict{Issuer: issuer, Subject: subject}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO user_identities(user_id,issuer,subject) VALUES(?,?,?)`, id, issuer, subject); err != nil {
		return 0, false, err
	}
	details, err := json.Marshal(map[string]string{"issuer": issuer, "subject": subject, "method": "verified_email"})
	if err != nil {
		return 0, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(user_id,action,resource_type,resource_id,details,ip_address) VALUES(?,'oidc_identity_link','user',?,?,?)`, id, id, string(details), ip); err != nil {
		return 0, false, err
	}
	return id, true, nil
}
