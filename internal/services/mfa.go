package services

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/posternproxy/posternproxy/internal/auth"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/security"
)

var ErrMFAInvalid = errors.New("invalid or expired MFA credentials")
var ErrMFAConflict = errors.New("MFA is unavailable for this account or enrollment state")

type MFAService struct {
	db    *sql.DB
	key   [32]byte
	users *UserService
}

func NewMFAService(db *sql.DB, key [32]byte, users *UserService) *MFAService {
	return &MFAService{db: db, key: key, users: users}
}

type MFAStatus struct {
	Enrolled               bool    `json:"enrolled"`
	EnabledAt              *string `json:"enabled_at"`
	RecoveryCodesRemaining int     `json:"recovery_codes_remaining"`
}

func (s *MFAService) Status(ctx context.Context, id int64) (*MFAStatus, error) {
	var status MFAStatus
	var source string
	err := s.db.QueryRowContext(ctx, `SELECT auth_source, totp_enabled_at,
 (SELECT count(*) FROM user_recovery_codes WHERE user_id=users.id AND used_at IS NULL)
 FROM users WHERE id=?`, id).Scan(&source, &status.EnabledAt, &status.RecoveryCodesRemaining)
	if err != nil {
		return nil, fmt.Errorf("read MFA status: %w", err)
	}
	if source != "local" {
		return nil, ErrMFAConflict
	}
	status.Enrolled = status.EnabledAt != nil
	return &status, nil
}

func (s *MFAService) Enroll(ctx context.Context, id int64, password string) (string, string, error) {
	user, err := s.users.GetByID(ctx, id)
	if err != nil {
		return "", "", err
	}
	if user != nil && user.AuthSource != "local" {
		return "", "", ErrMFAConflict
	}
	if user == nil || !user.IsActive || !auth.CheckPassword(user.PasswordHash, password) {
		return "", "", ErrMFAInvalid
	}
	if user.AuthSource != "local" || user.TOTPEnabledAt != nil {
		return "", "", ErrMFAConflict
	}
	secret, uri, err := security.NewTOTP(user.Email)
	if err != nil {
		return "", "", err
	}
	encrypted, err := security.Encrypt(s.key, secret)
	if err != nil {
		return "", "", err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret_encrypted=?,totp_last_step=0 WHERE id=? AND auth_source='local' AND is_active=1 AND totp_enabled_at IS NULL AND password_hash=?`, encrypted, id, user.PasswordHash)
	if err != nil {
		return "", "", fmt.Errorf("store pending MFA secret: %w", err)
	}
	if err = oneMFAChange(result); err != nil {
		return "", "", err
	}
	return secret, uri, nil
}

func oneMFAChange(result sql.Result) error {
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read MFA update count: %w", err)
	}
	if n != 1 {
		return ErrMFAInvalid
	}
	return nil
}

type mfaAccount struct {
	secret  string
	step    int64
	enabled sql.NullString
	hash    string
	source  string
}

func readMFAAccount(ctx context.Context, tx *sql.Tx, id int64) (mfaAccount, error) {
	var a mfaAccount
	err := tx.QueryRowContext(ctx, `SELECT coalesce(totp_secret_encrypted,''),totp_last_step,totp_enabled_at,password_hash,auth_source FROM users WHERE id=? AND is_active=1`, id).Scan(&a.secret, &a.step, &a.enabled, &a.hash, &a.source)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrMFAInvalid
	}
	return a, err
}

func (s *MFAService) acceptTOTP(ctx context.Context, tx *sql.Tx, id int64, a mfaAccount, code string) error {
	secret, err := security.Decrypt(s.key, a.secret)
	if err != nil {
		return ErrMFAInvalid
	}
	step, err := security.ValidateTOTP(secret, code, time.Now(), a.step)
	if err != nil {
		return ErrMFAInvalid
	}
	result, err := tx.ExecContext(ctx, `UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step=?`, step, id, a.step)
	if err != nil {
		return fmt.Errorf("record TOTP step: %w", err)
	}
	return oneMFAChange(result)
}

func replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, id int64) ([]string, error) {
	codes, err := security.NewRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, id); err != nil {
		return nil, err
	}
	for _, code := range codes {
		if _, err = tx.ExecContext(ctx, `INSERT INTO user_recovery_codes(user_id,code_hash) VALUES (?,?)`, id, security.RecoveryCodeHash(code)); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// Manage consumes the current TOTP in the same transaction as the account change.
func (s *MFAService) Manage(ctx context.Context, id int64, password, code, action string) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	a, err := readMFAAccount(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if a.source != "local" {
		return nil, ErrMFAConflict
	}
	if (action == "confirm") == a.enabled.Valid || a.secret == "" {
		return nil, ErrMFAConflict
	}
	if action != "confirm" && !auth.CheckPassword(a.hash, password) {
		return nil, ErrMFAInvalid
	}
	if err = s.acceptTOTP(ctx, tx, id, a, code); err != nil {
		return nil, err
	}
	var codes []string
	switch action {
	case "confirm":
		_, err = tx.ExecContext(ctx, `UPDATE users SET totp_enabled_at=datetime('now') WHERE id=?`, id)
		if err == nil {
			codes, err = replaceRecoveryCodes(ctx, tx, id)
		}
	case "regenerate":
		codes, err = replaceRecoveryCodes(ctx, tx, id)
	case "disable":
		err = clearMFA(ctx, tx, id)
	default:
		return nil, ErrMFAInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("change MFA: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return codes, nil
}

func clearMFA(ctx context.Context, tx *sql.Tx, id int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret_encrypted=NULL,totp_enabled_at=NULL,totp_last_step=0 WHERE id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM auth_mfa_challenges WHERE user_id=?`, id)
	return err
}

func (s *MFAService) Reset(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var source string
	if err = tx.QueryRowContext(ctx, `SELECT auth_source FROM users WHERE id=?`, id).Scan(&source); err != nil {
		return ErrMFAInvalid
	}
	if source != "local" {
		return ErrMFAConflict
	}
	if err = clearMFA(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *MFAService) Challenge(ctx context.Context, user *models.User) (string, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(random[:])
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM auth_mfa_challenges WHERE expires_at<=datetime('now')`); err != nil {
		return "", err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO auth_mfa_challenges(id_hash,user_id,expires_at)
 SELECT ?,id,datetime('now','+5 minutes') FROM users WHERE id=? AND password_hash=? AND role=? AND is_active=1 AND totp_enabled_at IS NOT NULL`, sessionHash(token), user.ID, user.PasswordHash, user.Role)
	if err != nil {
		return "", err
	}
	if err = oneMFAChange(result); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

func consumeRecovery(ctx context.Context, tx *sql.Tx, id int64, code string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,code_hash FROM user_recovery_codes WHERE user_id=? AND used_at IS NULL`, id)
	if err != nil {
		return err
	}
	var matched int64
	for rows.Next() {
		var codeID int64
		var hash string
		if err = rows.Scan(&codeID, &hash); err != nil {
			rows.Close()
			return err
		}
		if security.RecoveryCodeMatches(hash, code) {
			matched = codeID
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if matched == 0 {
		return ErrMFAInvalid
	}
	result, err := tx.ExecContext(ctx, `UPDATE user_recovery_codes SET used_at=datetime('now') WHERE id=? AND used_at IS NULL`, matched)
	if err != nil {
		return err
	}
	return oneMFAChange(result)
}

func (s *MFAService) Verify(ctx context.Context, token, code, recovery string) (*models.User, string, error) {
	if len(token) != 64 || (code == "") == (recovery == "") {
		return nil, "", ErrMFAInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	var id int64
	var attempts int
	err = tx.QueryRowContext(ctx, `SELECT user_id,attempts FROM auth_mfa_challenges WHERE id_hash=? AND expires_at>datetime('now') AND attempts<5`, sessionHash(token)).Scan(&id, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrMFAInvalid
	}
	if err != nil {
		return nil, "", err
	}
	a, err := readMFAAccount(ctx, tx, id)
	if err != nil {
		return nil, "", err
	}
	if a.source != "local" || !a.enabled.Valid {
		return nil, "", ErrMFAInvalid
	}
	method := "password+totp"
	if recovery != "" {
		method = "password+recovery"
		err = consumeRecovery(ctx, tx, id, recovery)
	} else {
		err = s.acceptTOTP(ctx, tx, id, a, code)
	}
	if err != nil && !errors.Is(err, ErrMFAInvalid) {
		return nil, "", err
	}
	if err != nil {
		if attempts >= 4 {
			_, err = tx.ExecContext(ctx, `DELETE FROM auth_mfa_challenges WHERE id_hash=?`, sessionHash(token))
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE auth_mfa_challenges SET attempts=attempts+1 WHERE id_hash=?`, sessionHash(token))
		}
		if err != nil {
			return nil, "", err
		}
		if err = tx.Commit(); err != nil {
			return nil, "", err
		}
		return nil, "", ErrMFAInvalid
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM auth_mfa_challenges WHERE id_hash=?`, sessionHash(token)); err != nil {
		return nil, "", err
	}
	if err = tx.Commit(); err != nil {
		return nil, "", err
	}
	user, err := s.users.GetByID(ctx, id)
	if err != nil {
		return nil, "", err
	}
	if user == nil || !user.IsActive || user.TOTPEnabledAt == nil || user.PasswordHash != a.hash {
		return nil, "", ErrMFAInvalid
	}
	user.MFAVerifiedSecret = a.secret
	return user, method, nil
}
