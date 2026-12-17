package agentconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"os"
)

const (
	maxCASize = 16 << 10
	// MaxFileSize bounds an enrollment file holding a full-size CA bundle.
	MaxFileSize = 32 << 10
)

// LoadCA reads the PEM bundle the operator configured for agents to trust. An
// empty path means agents rely on their host's CA store alone.
func LoadCA(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path) // #nosec G304 -- path is the operator's own controller setting, not request input
	if err != nil {
		return nil, fmt.Errorf("open controller CA file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCASize+1))
	if err != nil {
		return nil, fmt.Errorf("read controller CA file: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("controller CA file is empty")
	}
	if _, err := parseCA(data); err != nil {
		return nil, err
	}
	return data, nil
}

// DecodeCA reverses EncodedCA.
func DecodeCA(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("controller CA is not valid base64")
	}
	return data, nil
}

// EncodedCA returns the CA in the single-line form used in service environments,
// which cannot all carry multi-line PEM. It matches the enrollment JSON value.
func (c Config) EncodedCA() string {
	return base64.StdEncoding.EncodeToString(c.ControllerCA)
}

// TLSConfig returns the settings for connecting to the controller: the host's CA
// store plus the configured CA, or nil for Go's defaults when there is none.
func (c Config) TLSConfig() (*tls.Config, error) {
	if len(c.ControllerCA) == 0 {
		return nil, nil
	}
	certs, err := parseCA(c.ControllerCA)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system CA store: %w", err)
	}
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// parseCA accepts certificates only, so a key saved in the same file by mistake
// is refused instead of being sent to every agent.
func parseCA(data []byte) ([]*x509.Certificate, error) {
	if len(data) > maxCASize {
		return nil, fmt.Errorf("controller CA must be at most %d KiB", maxCASize>>10)
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("controller CA must contain only certificates, never a private key")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("controller CA contains an invalid certificate")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("controller CA must contain a PEM certificate")
	}
	return certs, nil
}
