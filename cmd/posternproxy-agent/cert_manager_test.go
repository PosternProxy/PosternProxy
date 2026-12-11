package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/certstore"
)

func signCSR(t *testing.T, csrPEM []byte) []byte {
	t.Helper()
	csr, _, err := certstore.ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: csr.DNSNames[0]},
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestResolveCertMaterialManagedKeyCustody(t *testing.T) {
	keyDir := t.TempDir()
	t.Setenv("POSTERNPROXY_MANAGED_KEY_DIR", keyDir)

	keyID, err := certstore.NewKeyID()
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, csrPEM, err := certstore.GenerateCSR([]string{"internal.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certstore.SaveLocalManagedKey(keyDir, keyID, keyPEM); err != nil {
		t.Fatal(err)
	}
	certPEM := signCSR(t, csrPEM)

	a := &agentClient{}

	// Reject a managed CertFile that unexpectedly includes key bytes over the wire.
	if _, err := a.resolveCertMaterial([]agent.CertFile{{
		CertID:       1,
		CertPEM:      certPEM,
		KeyPEM:       keyPEM,
		ManagedKeyID: keyID,
		Provenance:   certstore.ProvenanceManaged,
	}}); err == nil {
		t.Fatal("expected rejection when managed cert carries KeyPEM over the wire")
	}

	// Valid managed CertFile pairs public chain with node-local private key.
	mats, err := a.resolveCertMaterial([]agent.CertFile{{
		CertID:       1,
		CertPEM:      certPEM,
		ManagedKeyID: keyID,
		Provenance:   certstore.ProvenanceManaged,
	}})
	if err != nil {
		t.Fatalf("resolveCertMaterial: %v", err)
	}
	if len(mats) != 1 || mats[0].Provenance != certstore.ProvenanceManaged || mats[0].KeyID != keyID {
		t.Fatalf("unexpected resolved material: %+v", mats)
	}
	if !bytes.Equal(mats[0].Pair.Key, keyPEM) {
		t.Fatal("resolved managed key does not match node-local key")
	}

	// Verify StageConfig stages the paired cert+key cleanly.
	runtimeDir := t.TempDir()
	dirName := certstore.ManagedName(1, certPEM, keyID)
	rawCfg, _ := json.Marshal(map[string]any{
		"apps": map[string]any{
			"tls": map[string]any{
				"certificates": map[string]any{
					"load_files": []map[string]any{{
						"certificate": "/run/posternproxy-agent-certs/" + dirName + "/cert.pem",
						"key":         "/run/posternproxy-agent-certs/" + dirName + "/key.pem",
					}},
				},
			},
		},
	})
	if _, _, err := certstore.StageConfig(rawCfg, mats, runtimeDir); err != nil {
		t.Fatalf("StageConfig: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, dirName, "key.pem")); err != nil {
		t.Fatalf("staged managed key missing: %v", err)
	}
}

func TestApplyConfigFullSync_MissingManagedKeyStructuredError(t *testing.T) {
	keyDir := t.TempDir()
	t.Setenv("POSTERNPROXY_MANAGED_KEY_DIR", keyDir)

	missingID1, _ := certstore.NewKeyID()
	missingID2, _ := certstore.NewKeyID()
	_, csrPEM, err := certstore.GenerateCSR([]string{"wiped.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	certPEM := signCSR(t, csrPEM)

	a := &agentClient{}
	ok, errCode, _, missing := a.applyConfigFullSync(agent.ConfigFullSyncPayload{
		Config: json.RawMessage(`{}`),
		Certs: []agent.CertFile{
			{CertID: 1, CertPEM: certPEM, ManagedKeyID: missingID1, Provenance: certstore.ProvenanceManaged},
			{CertID: 2, CertPEM: certPEM, ManagedKeyID: missingID2, Provenance: certstore.ProvenanceManaged},
		},
	})
	if ok {
		t.Fatal("expected applyConfigFullSync to fail when node-local keys are missing")
	}
	if errCode != agent.ErrCodeMissingManagedKey {
		t.Fatalf("expected error code %q, got %q", agent.ErrCodeMissingManagedKey, errCode)
	}
	if len(missing) != 2 || missing[0] != missingID1 || missing[1] != missingID2 {
		t.Fatalf("expected both missing key IDs [%s %s], got %v", missingID1, missingID2, missing)
	}
}

func TestPruneSupersededManagedKeys_RetainsPendingKeyIDs(t *testing.T) {
	keyDir := t.TempDir()
	t.Setenv("POSTERNPROXY_MANAGED_KEY_DIR", keyDir)

	activeID, _ := certstore.NewKeyID()
	pendingID, _ := certstore.NewKeyID()
	orphanID, _ := certstore.NewKeyID()

	old := time.Now().Add(-2 * time.Hour)
	for _, id := range []string{activeID, pendingID, orphanID} {
		keyPEM, _, err := certstore.GenerateCSR([]string{"retain.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		path, err := certstore.SaveLocalManagedKey(keyDir, id, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}

	a := &agentClient{}
	a.pruneSupersededManagedKeys(
		[]agent.CertFile{{CertID: 1, ManagedKeyID: activeID, Provenance: certstore.ProvenanceManaged}},
		[]string{pendingID},
	)

	if _, err := certstore.LoadLocalManagedKey(keyDir, activeID); err != nil {
		t.Fatalf("active key should be retained: %v", err)
	}
	if _, err := certstore.LoadLocalManagedKey(keyDir, pendingID); err != nil {
		t.Fatalf("pending key listed in RetainManagedKeyIDs should be retained: %v", err)
	}
	if _, err := certstore.LoadLocalManagedKey(keyDir, orphanID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected aged orphan key to be pruned, got err=%v", err)
	}
}
