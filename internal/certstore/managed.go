package certstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/security"
)

var validKeyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{7,63}$`)

// ValidateKeyID checks that keyID is a safe filename stem for node-local key storage.
func ValidateKeyID(keyID string) error {
	if !validKeyIDPattern.MatchString(keyID) {
		return fmt.Errorf("invalid managed key identifier")
	}
	return nil
}

// NewKeyID returns a fresh 128-bit hex key identifier.
func NewKeyID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate managed key id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ManagedName computes the deterministic runtime directory name for a managed
// certificate without requiring the controller to possess the private key.
func ManagedName(id int64, certPEM []byte, keyID string) string {
	h := sha256.New()
	h.Write(certPEM)
	h.Write([]byte{0})
	h.Write([]byte(keyID))
	return "managed-" + strconv.FormatInt(id, 10) + "-" + hex.EncodeToString(h.Sum(nil))
}

// StageRuntimeManaged validates that p.Certificate matches p.Key and stages
// the pair into a managed-<id>-<hash> runtime directory with Caddy permissions.
func StageRuntimeManaged(root string, id int64, keyID string, p Pair) (string, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return "", err
	}
	if _, err := Validate(p, nil); err != nil {
		return "", err
	}
	return stage(root, ManagedName(id, p.Certificate, keyID), p.Certificate, p.Key, 0750, 0640)
}

// GenerateCSR creates a fresh ECDSA P-256 keypair and a PKCS#10 CSR covering
// domains. Callers on a serving node persist keyPEM locally and send only
// csrPEM to the controller.
func GenerateCSR(domains []string) (keyPEM []byte, csrPEM []byte, err error) {
	if len(domains) == 0 {
		return nil, nil, fmt.Errorf("at least one domain is required for CSR")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ECDSA key: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	tmpl := &x509.CertificateRequest{
		DNSNames: domains,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}

// ParseCSR decodes a single PKCS#10 CERTIFICATE REQUEST PEM block and verifies
// its self-signature.
func ParseCSR(csrPEM []byte) (*x509.CertificateRequest, []byte, error) {
	if len(csrPEM) == 0 || len(csrPEM) > MaxPEMSize {
		return nil, nil, fmt.Errorf("invalid CSR size")
	}
	block, rest := pem.Decode(bytes.TrimSpace(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, fmt.Errorf("expected a single CERTIFICATE REQUEST PEM block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("invalid CSR signature: %w", err)
	}
	return csr, block.Bytes, nil
}

// ValidateCertChain verifies that certPEM contains valid CERTIFICATE blocks,
// is usable for TLS server authentication, is currently within its validity
// window, and covers every requested domain.
func ValidateCertChain(certPEM []byte, domains []string) (*x509.Certificate, error) {
	if len(certPEM) == 0 || len(certPEM) > MaxPEMSize {
		return nil, fmt.Errorf("certificate material exceeds size limit")
	}
	remaining := bytes.TrimSpace(certPEM)
	var leaf *x509.Certificate
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("invalid data outside PEM block")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("certificate chain contains an unexpected PEM block")
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		if leaf == nil {
			leaf = parsed
		}
		remaining = bytes.TrimSpace(rest)
	}
	if leaf == nil {
		return nil, fmt.Errorf("empty certificate chain")
	}
	serverUsage := len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0
	for _, usage := range leaf.ExtKeyUsage {
		serverUsage = serverUsage || usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny
	}
	if !serverUsage {
		return nil, fmt.Errorf("certificate is not valid for TLS server authentication")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate is outside its validity period")
	}
	if err := verifyDomainCoverage(leaf, domains); err != nil {
		return nil, err
	}
	return leaf, nil
}

// VerifyCertMatchesCSR validates certPEM and confirms its leaf public key
// matches the public key in csrPEM.
func VerifyCertMatchesCSR(certPEM, csrPEM []byte, domains []string) (*x509.Certificate, error) {
	csr, _, err := ParseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := ValidateCertChain(certPEM, domains)
	if err != nil {
		return nil, err
	}
	eq, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(csr.PublicKey) {
		return nil, fmt.Errorf("issued certificate public key does not match CSR")
	}
	return leaf, nil
}

// SaveManagedCert stores the public certificate chain for a centrally-managed
// certificate at an immutable path under s.Root/managed-certs/.
func (s Store) SaveManagedCert(id int64, keyID string, certPEM []byte) (string, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return "", err
	}
	if _, err := ValidateCertChain(certPEM, nil); err != nil {
		return "", err
	}
	base := filepath.Join(s.Root, "managed-certs")
	name := ManagedName(id, certPEM, keyID)
	dir := filepath.Join(base, name)
	certPath := filepath.Join(dir, "cert.pem")
	if err := noSymlinks(base); err != nil {
		return "", err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("unsafe existing managed certificate directory")
		}
		existing, err := s.LoadManagedCert(certPath)
		if err != nil || !bytes.Equal(existing, certPEM) {
			return "", fmt.Errorf("existing managed certificate is inconsistent")
		}
		return certPath, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	tmp, err := os.MkdirTemp(base, ".stage-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := writeAtomicFile(filepath.Join(tmp, "cert.pem"), certPEM, 0600); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0700); err != nil { // #nosec G302 -- directory requires owner execute bit for traversal
		return "", err
	}
	if err := syncDirectory(tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	if err := syncDirectory(base); err != nil {
		return "", err
	}
	return certPath, nil
}

// LoadManagedCert reads a stored public managed certificate chain from s.Root.
func (s Store) LoadManagedCert(certPath string) ([]byte, error) {
	if err := within(s.Root, certPath); err != nil {
		return nil, err
	}
	if err := noSymlinks(certPath); err != nil {
		return nil, err
	}
	f, err := os.Open(certPath) // #nosec G304 -- path is checked within managed storage
	if err != nil {
		return nil, fmt.Errorf("open managed certificate: %w", err)
	}
	b, readErr := io.ReadAll(io.LimitReader(f, MaxPEMSize+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(b) > MaxPEMSize {
		return nil, fmt.Errorf("managed certificate exceeds size limit")
	}
	return b, nil
}

// SaveManagedKey encrypts and persists a local serving node's managed private
// key inside s.Root/managed-keys/ using AES-256-GCM.
func (s Store) SaveManagedKey(keyID string, keyPEM []byte) (string, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return "", err
	}
	if len(keyPEM) == 0 || len(keyPEM) > MaxPEMSize {
		return "", fmt.Errorf("managed key exceeds size limit")
	}
	enc, err := security.Encrypt(s.Key, string(keyPEM))
	if err != nil {
		return "", fmt.Errorf("encrypt managed key: %w", err)
	}
	return writeManagedKeyFile(filepath.Join(s.Root, "managed-keys"), keyID, []byte("enc:v1:"+enc))
}

// LoadManagedKey reads and decrypts a local serving node's managed private key.
func (s Store) LoadManagedKey(keyID string) ([]byte, error) {
	raw, err := readManagedKeyFile(filepath.Join(s.Root, "managed-keys"), keyID, 4*MaxPEMSize)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(raw, []byte("enc:v1:")) {
		return nil, fmt.Errorf("managed key is not encrypted")
	}
	plain, err := security.Decrypt(s.Key, strings.TrimPrefix(string(raw), "enc:v1:"))
	if err != nil {
		return nil, fmt.Errorf("decrypt managed key: %w", err)
	}
	return []byte(plain), nil
}

// SaveLocalManagedKey persists an agent-local private key on the serving node
// with 0700/0600 permissions. The key never leaves the serving node.
func SaveLocalManagedKey(dir, keyID string, keyPEM []byte) (string, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return "", err
	}
	if len(keyPEM) == 0 || len(keyPEM) > MaxPEMSize {
		return "", fmt.Errorf("managed key exceeds size limit")
	}
	return writeManagedKeyFile(dir, keyID, keyPEM)
}

// LoadLocalManagedKey reads a node-local managed private key from dir.
func LoadLocalManagedKey(dir, keyID string) ([]byte, error) {
	return readManagedKeyFile(dir, keyID, MaxPEMSize)
}

// PruneLocalManagedKeys removes unreferenced <keyID>.key.pem files in dir
// whose modification time is older than grace, preserving active keys and
// recently generated keys for in-flight orders.
func PruneLocalManagedKeys(dir string, keep map[string]bool, grace time.Duration) error {
	if err := noSymlinks(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-grace)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".key.pem") {
			continue
		}
		keyID := strings.TrimSuffix(entry.Name(), ".key.pem")
		if ValidateKeyID(keyID) != nil || keep[keyID] {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := within(dir, path); err != nil {
			return err
		}
		if err := noSymlinks(path); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if grace > 0 && info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("prune managed key %s: %w", keyID, err)
		}
	}
	return nil
}

// PruneManagedKeys removes unreferenced encrypted local managed keys from
// s.Root/managed-keys/ older than grace.
func (s Store) PruneManagedKeys(keep map[string]bool, grace time.Duration) error {
	return PruneLocalManagedKeys(filepath.Join(s.Root, "managed-keys"), keep, grace)
}

// PruneManagedCerts removes unreferenced managed-<id>-<hash> directories from
// s.Root/managed-certs/ whose modification time is older than grace.
func (s Store) PruneManagedCerts(keepDirs map[string]bool, grace time.Duration) error {
	base := filepath.Join(s.Root, "managed-certs")
	if err := noSymlinks(base); err != nil {
		return err
	}
	entries, err := os.ReadDir(base)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-grace)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !strings.HasPrefix(name, "managed-") || !managedName.MatchString(name) || keepDirs[name] {
			continue
		}
		path := filepath.Join(base, name)
		if err := within(base, path); err != nil {
			return err
		}
		if err := noSymlinks(path); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if grace > 0 && info.ModTime().After(cutoff) {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("prune managed cert %s: %w", name, err)
		}
	}
	return nil
}

func writeManagedKeyFile(dir, keyID string, data []byte) (string, error) {
	if err := noSymlinks(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0700); err != nil { // #nosec G302 -- directory requires owner execute bit for traversal
		return "", err
	}
	target := filepath.Join(dir, keyID+".key.pem")
	if err := within(dir, target); err != nil {
		return "", err
	}
	if err := noSymlinks(target); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".key-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	_, writeErr := tmp.Write(data)
	modeErr := tmp.Chmod(0600)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	for _, e := range []error{writeErr, modeErr, syncErr, closeErr} {
		if e != nil {
			return "", e
		}
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return "", err
	}
	if err := syncDirectory(dir); err != nil {
		return "", err
	}
	return target, nil
}

func readManagedKeyFile(dir, keyID string, limit int64) ([]byte, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	target := filepath.Join(dir, keyID+".key.pem")
	if err := within(dir, target); err != nil {
		return nil, err
	}
	if err := noSymlinks(target); err != nil {
		return nil, err
	}
	f, err := os.Open(target) // #nosec G304 -- path is validated against keyID and confined to dir
	if err != nil {
		return nil, fmt.Errorf("open managed key: %w", err)
	}
	b, readErr := io.ReadAll(io.LimitReader(f, limit+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("managed key exceeds size limit")
	}
	return b, nil
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) // #nosec G304 -- path is inside private staging dir
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	modeErr := f.Chmod(mode)
	syncErr := f.Sync()
	closeErr := f.Close()
	for _, e := range []error{writeErr, modeErr, syncErr, closeErr} {
		if e != nil {
			return e
		}
	}
	return nil
}
