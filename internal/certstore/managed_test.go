package certstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func signCSRForTest(t *testing.T, csrPEM []byte) []byte {
	t.Helper()
	csr, _, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: csr.DNSNames[0]},
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return buf.Bytes()
}

func TestGenerateCSRAndVerifyMatchesCSR(t *testing.T) {
	_, csrPEM, err := GenerateCSR([]string{"service.example.com"})
	if err != nil {
		t.Fatalf("GenerateCSR: %v", err)
	}
	certPEM := signCSRForTest(t, csrPEM)
	leaf, err := VerifyCertMatchesCSR(certPEM, csrPEM, []string{"service.example.com"})
	if err != nil {
		t.Fatalf("VerifyCertMatchesCSR: %v", err)
	}
	if leaf.DNSNames[0] != "service.example.com" {
		t.Fatalf("unexpected DNSName: %v", leaf.DNSNames)
	}

	_, otherCSRPEM, err := GenerateCSR([]string{"service.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCertMatchesCSR(certPEM, otherCSRPEM, []string{"service.example.com"}); err == nil {
		t.Fatal("expected mismatch error when certificate public key differs from CSR")
	}
	if _, err := VerifyCertMatchesCSR(certPEM, csrPEM, []string{"other.example.com"}); err == nil {
		t.Fatal("expected domain coverage error")
	}
}

func TestValidateKeyIDRejectsUnsafeValues(t *testing.T) {
	bad := []string{"", "short", "../escape", "a/b/c1234567", "UPPERCASE1234567", "has space 123456"}
	for _, id := range bad {
		if err := ValidateKeyID(id); err == nil {
			t.Errorf("expected ValidateKeyID(%q) to fail", id)
		}
	}
	good, err := NewKeyID()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateKeyID(good); err != nil {
		t.Errorf("expected ValidateKeyID(%q) to pass: %v", good, err)
	}
}

func TestManagedKeyEncryptionAndLegacyPruneSafety(t *testing.T) {
	root := t.TempDir()
	var key [32]byte
	key[0] = 7
	store := Store{Root: root, Key: key}

	keyPEM, csrPEM, err := GenerateCSR([]string{"internal.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := NewKeyID()
	if err != nil {
		t.Fatal(err)
	}
	keyPath, err := store.SaveManagedKey(keyID, keyPEM)
	if err != nil {
		t.Fatalf("SaveManagedKey: %v", err)
	}
	rawOnDisk, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(rawOnDisk, []byte("enc:v1:")) || bytes.Contains(rawOnDisk, []byte("PRIVATE KEY")) {
		t.Fatal("local managed key on controller must be encrypted at rest")
	}
	loaded, err := store.LoadManagedKey(keyID)
	if err != nil || !bytes.Equal(loaded, keyPEM) {
		t.Fatalf("LoadManagedKey mismatch: %v", err)
	}

	certPEM := signCSRForTest(t, csrPEM)
	certPath, err := store.SaveManagedCert(1, keyID, certPEM)
	if err != nil {
		t.Fatalf("SaveManagedCert: %v", err)
	}
	loadedCert, err := store.LoadManagedCert(certPath)
	if err != nil || !bytes.Equal(loadedCert, certPEM) {
		t.Fatalf("LoadManagedCert mismatch: %v", err)
	}

	// PruneLegacy on a node cert dir must never touch managed-keys.
	agentDir := t.TempDir()
	managedDir := filepath.Join(agentDir, "managed-keys")
	localPath, err := SaveLocalManagedKey(managedDir, keyID, keyPEM)
	if err != nil {
		t.Fatalf("SaveLocalManagedKey: %v", err)
	}
	if err := PruneLegacy(agentDir); err != nil {
		t.Fatalf("PruneLegacy: %v", err)
	}
	if _, err := os.Stat(localPath); err != nil {
		t.Fatalf("PruneLegacy removed managed key: %v", err)
	}
}

func TestStageConfigCustomAndManagedShareIDSpace(t *testing.T) {
	runtimeDir := t.TempDir()

	customKey, customCSR, err := GenerateCSR([]string{"custom.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	customCert := signCSRForTest(t, customCSR)
	customPair := Pair{Certificate: customCert, Key: customKey}
	customName := Name(1, customPair)

	managedKey, managedCSR, err := GenerateCSR([]string{"managed.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	managedCert := signCSRForTest(t, managedCSR)
	keyID, err := NewKeyID()
	if err != nil {
		t.Fatal(err)
	}
	managedPair := Pair{Certificate: managedCert, Key: managedKey}
	managedDirName := ManagedName(1, managedCert, keyID)

	rawCfg, err := json.Marshal(map[string]any{
		"apps": map[string]any{
			"tls": map[string]any{
				"certificates": map[string]any{
					"load_files": []map[string]any{
						{"certificate": "/run/certs/" + customName + "/cert.pem", "key": "/run/certs/" + customName + "/key.pem", "tags": []string{"cert_1"}},
						{"certificate": "/run/certs/" + managedDirName + "/cert.pem", "key": "/run/certs/" + managedDirName + "/key.pem", "tags": []string{"managed_cert_1"}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	out, keep, err := StageConfig(rawCfg, []Material{
		{ID: 1, Provenance: ProvenanceCustom, Pair: customPair},
		{ID: 1, Provenance: ProvenanceManaged, KeyID: keyID, Pair: managedPair},
	}, runtimeDir)
	if err != nil {
		t.Fatalf("StageConfig: %v", err)
	}
	if !keep[customName] || !keep[managedDirName] {
		t.Fatalf("expected both custom and managed dirs in keep set: %+v", keep)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, managedDirName, "cert.pem")); err != nil {
		t.Fatalf("staged managed cert missing: %v", err)
	}
	if !bytes.Contains(out, []byte(managedDirName)) {
		t.Fatal("rewritten config did not retain managed loader path")
	}

	// Pruning with only customName retained retires the managed runtime dir.
	if err := PruneRuntime(runtimeDir, map[string]bool{customName: true}); err != nil {
		t.Fatalf("PruneRuntime: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, managedDirName)); !os.IsNotExist(err) {
		t.Fatalf("expected inactive managed runtime dir to be pruned, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, customName, "cert.pem")); err != nil {
		t.Fatalf("expected active custom runtime dir to stay: %v", err)
	}
}

func TestPruneManagedKeysAndCertsRespectsKeepAndGrace(t *testing.T) {
	root := t.TempDir()
	var encKey [32]byte
	encKey[0] = 19
	store := Store{Root: root, Key: encKey}

	activeKeyID, _ := NewKeyID()
	recentKeyID, _ := NewKeyID()
	staleKeyID, _ := NewKeyID()
	keyPEM, csrPEM, err := GenerateCSR([]string{"gc.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	certPEM := signCSRForTest(t, csrPEM)

	activeKeyPath, err := store.SaveManagedKey(activeKeyID, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	recentKeyPath, err := store.SaveManagedKey(recentKeyID, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	staleKeyPath, err := store.SaveManagedKey(staleKeyID, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(staleKeyPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	if err := store.PruneManagedKeys(map[string]bool{activeKeyID: true}, time.Hour); err != nil {
		t.Fatalf("PruneManagedKeys: %v", err)
	}
	if _, err := os.Stat(activeKeyPath); err != nil {
		t.Fatalf("active key should be retained: %v", err)
	}
	if _, err := os.Stat(recentKeyPath); err != nil {
		t.Fatalf("recent in-flight key should be retained within grace window: %v", err)
	}
	if _, err := os.Stat(staleKeyPath); !os.IsNotExist(err) {
		t.Fatalf("stale unreferenced key should be pruned, err=%v", err)
	}

	// Verify controller managed-certs pruning behaves identically.
	activeCertPath, err := store.SaveManagedCert(1, activeKeyID, certPEM)
	if err != nil {
		t.Fatal(err)
	}
	staleCertPath, err := store.SaveManagedCert(1, staleKeyID, certPEM)
	if err != nil {
		t.Fatal(err)
	}
	staleCertDir := filepath.Dir(staleCertPath)
	if err := os.Chtimes(staleCertDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	keepDirs := map[string]bool{filepath.Base(filepath.Dir(activeCertPath)): true}
	if err := store.PruneManagedCerts(keepDirs, time.Hour); err != nil {
		t.Fatalf("PruneManagedCerts: %v", err)
	}
	if _, err := os.Stat(activeCertPath); err != nil {
		t.Fatalf("active managed cert should remain: %v", err)
	}
	if _, err := os.Stat(staleCertDir); !os.IsNotExist(err) {
		t.Fatalf("stale managed cert dir should be pruned, err=%v", err)
	}
}
