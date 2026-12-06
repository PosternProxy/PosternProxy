package models

// ManagedCertificateStatus values represent the lifecycle of a centrally
// orchestrated ACME certificate for a server in remote validation mode.
const (
	ManagedCertPending        = "pending"
	ManagedCertIssuing        = "issuing"
	ManagedCertActive         = "active"
	ManagedCertRenewalPending = "renewal_pending"
	ManagedCertError          = "error"
)

// ManagedCertificate tracks a certificate issued by the controller on behalf of
// a remote-validation serving node. Private keys remain on the serving node
// under KeyID; CertPath holds the controller's copy of the public chain.
type ManagedCertificate struct {
	ID                  int64    `json:"id"`
	ServerID            int64    `json:"server_id"`
	ServerName          string   `json:"server_name,omitempty"`
	ValidatorServerID   *int64   `json:"validator_server_id,omitempty"`
	ValidatorServerName string   `json:"validator_server_name,omitempty"`
	ValidatorOnline     bool     `json:"validator_online"`
	SubjectKey          string   `json:"subject_key"`
	Domain              string   `json:"domain"`
	DomainNames         []string `json:"domain_names"`
	IssuedDomains       []string `json:"issued_domains"`
	KeyID               string   `json:"-"`
	CertPath            *string  `json:"-"`
	KeyPath             *string  `json:"-"`
	ExpiresAt           *string  `json:"expires_at"`
	RenewAfter          *string  `json:"renew_after"`
	Status              string   `json:"status"`
	LastError           string   `json:"last_error,omitempty"`
	LastAttemptAt       *string  `json:"last_attempt_at"`
	ConsecutiveFailures int      `json:"consecutive_failures"`
	NextRetryAt         *string  `json:"next_retry_at,omitempty"`
	PendingKeyID        string   `json:"-"`
	PendingCSRPEM       string   `json:"-"`
	PendingDomains      []string `json:"-"`
	ARICertID           string   `json:"-"`
	ARINextCheckAt      *string  `json:"-"`
	CreatedAt           string   `json:"created_at"`
	UpdatedAt           string   `json:"updated_at"`
}
