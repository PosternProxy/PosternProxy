package services

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
)

// mockACMEServer implements the subset of RFC 8555 ACME v2 used by
// golang.org/x/crypto/acme (directory, new-nonce, new-account, new-order,
// authz, http-01 challenge verification via callback, finalize with BYO-CSR,
// and cert download).
type mockACMEServer struct {
	srv               *httptest.Server
	caKey             *ecdsa.PrivateKey
	caCert            *x509.Certificate
	verifyHTTP01      func(host, token string) (string, bool)
	mu                sync.Mutex
	requests          int
	orderSeq          int
	certSeq           int64
	orders            map[string]*mockACMEOrder
	failValidation    bool
	failDomain        string
	rateLimitOrders   bool
	rateLimitDetail   string
	rateLimitRetrySec int
	enableARI         bool
	ariWindowStart    time.Time
	ariWindowEnd      time.Time
	ariRetrySec       int
	replacesSeen      []string
	deactivatedAuthzs []string
}

type mockACMEAuthz struct {
	domain      string
	token       string
	valid       bool
	deactivated bool
}

type mockACMEOrder struct {
	authzs  []*mockACMEAuthz
	status  string
	certDER [][]byte
}

func newMockACMEServer(t *testing.T, verify func(host, token string) (string, bool)) *mockACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock ACME CA"},
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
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
	m := &mockACMEServer{
		caKey:        caKey,
		caCert:       caCert,
		verifyHTTP01: verify,
		orders:       make(map[string]*mockACMEOrder),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockACMEServer) directoryURL() string { return m.srv.URL + "/directory" }

func (m *mockACMEServer) requestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests
}

func decodeJWSPayload(r *http.Request) ([]byte, error) {
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		return nil, err
	}
	if env.Payload == "" {
		return nil, nil
	}
	return base64.RawURLEncoding.DecodeString(env.Payload)
}

func (m *mockACMEServer) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.requests++
	m.mu.Unlock()

	w.Header().Set("Replay-Nonce", "test-nonce-12345")
	w.Header().Set("Content-Type", "application/json")

	base := m.srv.URL
	switch {
	case r.URL.Path == "/directory":
		dir := map[string]string{
			"newNonce":   base + "/new-nonce",
			"newAccount": base + "/new-account",
			"newOrder":   base + "/new-order",
		}
		m.mu.Lock()
		if m.enableARI {
			dir["renewalInfo"] = base + "/ari"
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(dir)
	case r.URL.Path == "/new-nonce":
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/new-account":
		payload, _ := decodeJWSPayload(r)
		var req struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		_ = json.Unmarshal(payload, &req)
		w.Header().Set("Location", base+"/acct/1")
		if req.OnlyReturnExisting {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "orders": base + "/orders"})
	case r.URL.Path == "/acct/1":
		w.Header().Set("Location", base+"/acct/1")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "orders": base + "/orders"})
	case strings.HasPrefix(r.URL.Path, "/ari/"):
		m.mu.Lock()
		start, end, retrySec := m.ariWindowStart, m.ariWindowEnd, m.ariRetrySec
		m.mu.Unlock()
		if start.IsZero() {
			start = time.Now().UTC().Add(55 * 24 * time.Hour)
			end = start.Add(24 * time.Hour)
		}
		if retrySec > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"suggestedWindow": map[string]string{
				"start": start.UTC().Format(time.RFC3339),
				"end":   end.UTC().Format(time.RFC3339),
			},
		})
	case r.URL.Path == "/new-order":
		m.mu.Lock()
		rl, rlDetail, rlSec := m.rateLimitOrders, m.rateLimitDetail, m.rateLimitRetrySec
		m.mu.Unlock()
		if rl {
			if rlSec > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(rlSec))
			}
			if rlDetail == "" {
				rlDetail = "too many new orders recently"
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "urn:ietf:params:acme:error:rateLimited",
				"detail": rlDetail,
			})
			return
		}
		payload, _ := decodeJWSPayload(r)
		var req struct {
			Identifiers []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
			Replaces string `json:"replaces"`
		}
		_ = json.Unmarshal(payload, &req)
		m.mu.Lock()
		if req.Replaces != "" {
			m.replacesSeen = append(m.replacesSeen, req.Replaces)
		}
		m.orderSeq++
		id := "ord" + strconv.Itoa(m.orderSeq)
		authzs := make([]*mockACMEAuthz, 0, len(req.Identifiers))
		authzURLs := make([]string, 0, len(req.Identifiers))
		for i, ident := range req.Identifiers {
			authzs = append(authzs, &mockACMEAuthz{
				domain: ident.Value,
				token:  "tok-" + strings.ReplaceAll(ident.Value, ".", "_"),
			})
			authzURLs = append(authzURLs, base+"/authz/"+id+"/"+strconv.Itoa(i))
		}
		ord := &mockACMEOrder{authzs: authzs, status: "pending"}
		m.orders[id] = ord
		m.mu.Unlock()
		w.Header().Set("Location", base+"/order/"+id)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         ord.status,
			"identifiers":    req.Identifiers,
			"authorizations": authzURLs,
			"finalize":       base + "/finalize/" + id,
		})
	case strings.HasPrefix(r.URL.Path, "/authz/"):
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/authz/"), "/")
		id := parts[0]
		idx, _ := strconv.Atoi(parts[1])
		payload, _ := decodeJWSPayload(r)
		var req struct {
			Status string `json:"status"`
		}
		_ = json.Unmarshal(payload, &req)
		m.mu.Lock()
		a := m.orders[id].authzs[idx]
		if req.Status == "deactivated" {
			a.deactivated = true
			m.deactivatedAuthzs = append(m.deactivatedAuthzs, a.domain)
		}
		status := "pending"
		chStatus := "pending"
		if a.deactivated {
			status = "deactivated"
		} else if a.valid {
			status = "valid"
			chStatus = "valid"
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     status,
			"identifier": map[string]string{"type": "dns", "value": a.domain},
			"challenges": []map[string]any{{
				"type":   "http-01",
				"url":    base + "/chall/" + id + "/" + parts[1],
				"token":  a.token,
				"status": chStatus,
			}},
		})
	case strings.HasPrefix(r.URL.Path, "/chall/"):
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/chall/"), "/")
		id := parts[0]
		idx, _ := strconv.Atoi(parts[1])
		m.mu.Lock()
		ord := m.orders[id]
		a := ord.authzs[idx]
		fail := m.failValidation || (m.failDomain != "" && m.failDomain == a.domain)
		m.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "forced test validation failure for " + a.domain})
			return
		}
		gotAuth, ok := m.verifyHTTP01(a.domain, a.token)
		if !ok || !strings.HasPrefix(gotAuth, a.token+".") {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "validator did not serve expected HTTP-01 key authorization"})
			return
		}
		m.mu.Lock()
		a.valid = true
		allValid := true
		for _, candidate := range ord.authzs {
			if !candidate.valid {
				allValid = false
				break
			}
		}
		if allValid {
			ord.status = "ready"
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":   "http-01",
			"url":    base + "/chall/" + id + "/" + parts[1],
			"token":  a.token,
			"status": "valid",
		})
	case strings.HasPrefix(r.URL.Path, "/order/"):
		id := strings.TrimPrefix(r.URL.Path, "/order/")
		m.mu.Lock()
		ord := m.orders[id]
		idents := make([]map[string]string, 0, len(ord.authzs))
		authzURLs := make([]string, 0, len(ord.authzs))
		for i, a := range ord.authzs {
			idents = append(idents, map[string]string{"type": "dns", "value": a.domain})
			authzURLs = append(authzURLs, base+"/authz/"+id+"/"+strconv.Itoa(i))
		}
		resp := map[string]any{
			"status":         ord.status,
			"identifiers":    idents,
			"authorizations": authzURLs,
			"finalize":       base + "/finalize/" + id,
		}
		if len(ord.certDER) > 0 {
			resp["certificate"] = base + "/cert/" + id
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)
	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		id := strings.TrimPrefix(r.URL.Path, "/finalize/")
		payload, _ := decodeJWSPayload(r)
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.certSeq++
		serial := 40 + m.certSeq
		m.mu.Unlock()
		leafTmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(serial),
			Subject:        pkix.Name{CommonName: csr.DNSNames[0]},
			DNSNames:       csr.DNSNames,
			AuthorityKeyId: m.caCert.SubjectKeyId,
			NotBefore:      time.Now().Add(-time.Hour),
			NotAfter:       time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, csr.PublicKey, m.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		m.mu.Lock()
		ord := m.orders[id]
		ord.certDER = [][]byte{leafDER, m.caCert.Raw}
		ord.status = "valid"
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": base + "/cert/" + id,
		})
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		id := strings.TrimPrefix(r.URL.Path, "/cert/")
		m.mu.Lock()
		chain := m.orders[id].certDER
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		for _, der := range chain {
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
	default:
		http.NotFound(w, r)
	}
}

// stopFakeAgent closes a fake agent's connection and waits for its goroutine.
// The goroutine reports failures on the test and uses its temporary
// directories, so it must finish before the test does.
func stopFakeAgent(conn *websocket.Conn, done <-chan struct{}) {
	_ = conn.Close()
	<-done
}

func TestCertManager_SelfModeDoesZeroACMEActivity(t *testing.T) {
	db := testDB(t)
	acmeSrv := newMockACMEServer(t, nil)
	var encKey [32]byte
	encKey[0] = 3
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	cm := NewCertManagerService(db, nil, nil, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 0, nil)

	if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled) VALUES (1, '["self.example.com"]', '127.0.0.1', 8080, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("ReconcileAll: %v", err)
	}
	if acmeSrv.requestCount() != 0 {
		t.Fatalf("expected 0 ACME requests in self mode, got %d", acmeSrv.requestCount())
	}
}

func TestCertManager_RemoteIssuanceKeyCustodyAndChallengeCleanup(t *testing.T) {
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 11
	certDir := t.TempDir()
	store := certstore.Store{Root: certDir, Key: encKey}

	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	// Create edge validator (server 2, self mode) and internal serving node (server 3, remote mode).
	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-validator", "203.0.113.10")
	servingID := insertNamedServer(t, serverSvc, "internal-proxy", "10.20.30.40")
	if _, err := db.Exec(`UPDATE server_config_state SET applied_revision = desired_revision, status = 'applied' WHERE server_id = ?`, validatorID); err != nil {
		t.Fatal(err)
	}
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
	}, "192.0.2.1"); err != nil {
		t.Fatalf("SetTLSValidation: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["service.example.com"]', '10.20.30.50', 8080, 1, 1, 'proxy_host_1')`, servingID); err != nil {
		t.Fatal(err)
	}

	// Track active challenges installed on validator agent and wire traffic on both channels.
	var valMu sync.Mutex
	validatorChallenges := make(map[string]string) // host/token -> keyAuth
	var validatorWire, servingWire [][]byte

	// Serving node keeps its generated private key strictly in its own local dir.
	servingKeyDir := t.TempDir()
	servingRuntimeDir := t.TempDir()
	var servingMu sync.Mutex
	var servingLocalKeyPEM []byte
	var servingLastSync agent.ConfigFullSyncPayload
	syncApplied := make(chan struct{}, 4)

	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("server_id") {
		case "validator":
			hub.ServeWS(validatorID, w, r, nil)
		case "serving":
			hub.ServeWS(servingID, w, r, nil)
		}
	}))
	defer wsServer.Close()
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	// Connect mock validator agent.
	valConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?server_id=validator", nil)
	if err != nil {
		t.Fatalf("dial validator ws: %v", err)
	}
	defer valConn.Close()
	go func() {
		for {
			_, raw, err := valConn.ReadMessage()
			if err != nil {
				return
			}
			valMu.Lock()
			validatorWire = append(validatorWire, append([]byte(nil), raw...))
			valMu.Unlock()
			var msg agent.Message
			if err := json.Unmarshal(raw, &msg); err != nil {
				continue
			}
			if msg.Kind == agent.KindACMEChallenge {
				var p agent.ACMEChallengePayload
				_ = json.Unmarshal(msg.Payload, &p)
				valMu.Lock()
				if p.Action == "present" {
					validatorChallenges[p.Host+"/"+p.Token] = p.KeyAuth
				} else if p.Action == "clean" {
					delete(validatorChallenges, p.Host+"/"+p.Token)
				}
				valMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID:   msg.ID,
					CommandKind: msg.Kind,
					Success:     true,
				})
				_ = valConn.WriteJSON(reply)
			}
		}
	}()

	// Connect mock serving agent (implements BYO-CSR key custody + StageConfig).
	srvConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?server_id=serving", nil)
	if err != nil {
		t.Fatalf("dial serving ws: %v", err)
	}
	servingDone := make(chan struct{})
	defer stopFakeAgent(srvConn, servingDone)
	go func() {
		defer close(servingDone)
		for {
			_, raw, err := srvConn.ReadMessage()
			if err != nil {
				return
			}
			servingMu.Lock()
			servingWire = append(servingWire, append([]byte(nil), raw...))
			servingMu.Unlock()
			var msg agent.Message
			if err := json.Unmarshal(raw, &msg); err != nil {
				continue
			}
			switch msg.Kind {
			case agent.KindGenerateCSR:
				var p agent.GenerateCSRPayload
				_ = json.Unmarshal(msg.Payload, &p)
				keyPEM, csrPEM, err := certstore.GenerateCSR(p.Domains)
				if err != nil {
					t.Errorf("serving GenerateCSR: %v", err)
					return
				}
				if _, err := certstore.SaveLocalManagedKey(servingKeyDir, p.KeyID, keyPEM); err != nil {
					t.Errorf("serving SaveLocalManagedKey: %v", err)
					return
				}
				servingMu.Lock()
				servingLocalKeyPEM = keyPEM
				servingMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCSRResult, agent.CSRResultPayload{
					CommandID: msg.ID,
					KeyID:     p.KeyID,
					CSRPEM:    csrPEM,
					Success:   true,
				})
				replyBytes, _ := json.Marshal(reply)
				servingMu.Lock()
				servingWire = append(servingWire, replyBytes)
				servingMu.Unlock()
				_ = srvConn.WriteJSON(reply)
			case agent.KindConfigFullSync:
				var p agent.ConfigFullSyncPayload
				_ = json.Unmarshal(msg.Payload, &p)
				mats := make([]certstore.Material, 0, len(p.Certs))
				for _, c := range p.Certs {
					if c.Provenance == certstore.ProvenanceManaged {
						if len(c.KeyPEM) > 0 {
							t.Errorf("managed cert leaked KeyPEM over the wire")
						}
						keyPEM, err := certstore.LoadLocalManagedKey(servingKeyDir, c.ManagedKeyID)
						if err != nil {
							t.Errorf("load node-local key: %v", err)
							return
						}
						mats = append(mats, certstore.Material{
							ID:         c.CertID,
							Provenance: certstore.ProvenanceManaged,
							KeyID:      c.ManagedKeyID,
							Pair:       certstore.Pair{Certificate: c.CertPEM, Key: keyPEM},
						})
					}
				}
				if _, _, err := certstore.StageConfig(p.Config, mats, servingRuntimeDir); err != nil {
					t.Errorf("serving StageConfig failed: %v", err)
					return
				}
				servingMu.Lock()
				servingLastSync = p
				servingMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID:   msg.ID,
					Revision:    msg.Revision,
					CommandKind: msg.Kind,
					Success:     true,
				})
				_ = srvConn.WriteJSON(reply)
				select {
				case syncApplied <- struct{}{}:
				default:
				}
			}
		}
	}()

	// Wait until hub registers both agents online.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hub.IsOnline(validatorID) && hub.IsOnline(servingID) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !hub.IsOnline(validatorID) || !hub.IsOnline(servingID) {
		t.Fatal("mock agents did not come online in hub")
	}

	// Mock ACME server verifies challenge directly against validator's live challenge table.
	acmeSrv := newMockACMEServer(t, func(host, token string) (string, bool) {
		valMu.Lock()
		defer valMu.Unlock()
		ka, ok := validatorChallenges[host+"/"+token]
		return ka, ok
	})

	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 0, nil)

	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("ReconcileAll: %v", err)
	}

	select {
	case <-syncApplied:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serving node to stage and apply issued certificate")
	}

	// Verify managed certificate is active in DB.
	list, err := cm.ListManaged(context.Background(), &servingID)
	if err != nil || len(list) != 1 || list[0].Status != models.ManagedCertActive || list[0].Domain != "service.example.com" {
		t.Fatalf("unexpected managed cert list: %+v err=%v", list, err)
	}

	// Verify serving node received disable_certificates: true and managed CertFile without KeyPEM.
	servingMu.Lock()
	lastSync := servingLastSync
	localKey := append([]byte(nil), servingLocalKeyPEM...)
	sWire := append([][]byte(nil), servingWire...)
	servingMu.Unlock()
	if !bytes.Contains(lastSync.Config, []byte(`"disable_certificates":true`)) {
		t.Fatalf("serving node config must disable local auto-HTTPS certs: %s", string(lastSync.Config))
	}
	if len(lastSync.Certs) != 1 || lastSync.Certs[0].Provenance != certstore.ProvenanceManaged || len(lastSync.Certs[0].KeyPEM) != 0 {
		t.Fatalf("unexpected serving CertFiles: %+v", lastSync.Certs)
	}

	// Verify validator has zero lingering active challenges after order completes.
	if rem := cm.ActiveChallenges(validatorID); len(rem) != 0 {
		t.Fatalf("expected 0 active challenges on validator after issuance, got %+v", rem)
	}
	valMu.Lock()
	if len(validatorChallenges) != 0 {
		t.Fatalf("validator retained stale challenge routes: %+v", validatorChallenges)
	}
	vWire := append([][]byte(nil), validatorWire...)
	valMu.Unlock()

	// Verify validator buildInput never serves service.example.com on :443 or :80 after issuance.
	valIn, err := syncSvc.buildInput(context.Background(), validatorID)
	if err != nil {
		t.Fatal(err)
	}
	valCfg, err := caddy.BuildFullConfig(valIn)
	if err != nil {
		t.Fatal(err)
	}
	valCfgBytes, _ := json.Marshal(valCfg)
	if bytes.Contains(valCfgBytes, []byte("service.example.com")) {
		t.Fatalf("validator config must not reference serving site after cleanup: %s", string(valCfgBytes))
	}

	// Key custody audit: serving node's private key MUST NOT appear on either
	// WebSocket channel or anywhere in the controller's certificate store.
	if len(localKey) == 0 {
		t.Fatal("serving node did not generate a local private key")
	}
	keyBody := strings.TrimSpace(string(localKey))
	for _, frame := range vWire {
		if bytes.Contains(frame, []byte("PRIVATE KEY")) || bytes.Contains(frame, []byte(keyBody)) {
			t.Fatal("private key material leaked onto validator channel")
		}
	}
	for _, frame := range sWire {
		if bytes.Contains(frame, []byte("PRIVATE KEY")) || bytes.Contains(frame, []byte(keyBody)) {
			t.Fatal("private key material crossed serving channel")
		}
	}
	err = filepath.WalkDir(certDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, []byte(keyBody)) {
			t.Fatalf("serving private key persisted on controller at %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify controller's ACME account key is encrypted in SQLite.
	var acctEnc string
	if err := db.QueryRow(`SELECT key_encrypted FROM acme_accounts WHERE directory_url = ?`, acmeSrv.directoryURL()).Scan(&acctEnc); err != nil {
		t.Fatalf("read acme_accounts: %v", err)
	}
	if strings.Contains(acctEnc, "PRIVATE KEY") {
		t.Fatal("controller ACME account key must be encrypted at rest")
	}
}

func TestCertManager_ValidatorUnreachableAtRenewalDegradesGracefully(t *testing.T) {
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 22
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-offline", "203.0.113.20")
	servingID := insertNamedServer(t, serverSvc, "internal-keep-serving", "10.20.30.60")
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
	}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["keepalive.example.com"]', '10.20.30.70', 8080, 1, 1, 'proxy_host_2')`, servingID); err != nil {
		t.Fatal(err)
	}

	// Stage a valid existing managed certificate whose renew_after is already past,
	// while expires_at is still weeks in the future.
	_, csrPEM, err := certstore.GenerateCSR([]string{"keepalive.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _ := acceptanceCertificatePair(t, "keepalive.example.com", time.Now().Add(-60*24*time.Hour), time.Now().Add(20*24*time.Hour))
	_ = csrPEM
	keyID, err := certstore.NewKeyID()
	if err != nil {
		t.Fatal(err)
	}
	certPath, err := store.SaveManagedCert(1, keyID, certPEM)
	if err != nil {
		t.Fatal(err)
	}
	expStr := time.Now().UTC().Add(20 * 24 * time.Hour).Format(time.RFC3339)
	renewStr := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	if _, err := db.Exec(`
		INSERT INTO managed_certificates (id, server_id, subject_key, domain, domain_names, issued_domains, key_id, cert_path, expires_at, renew_after, status)
		VALUES (1, ?, 'domain:keepalive.example.com', 'keepalive.example.com', '["keepalive.example.com"]', '["keepalive.example.com"]', ?, ?, ?, ?, 'active')`,
		servingID, keyID, certPath, expStr, renewStr); err != nil {
		t.Fatal(err)
	}

	// Validator is offline (not registered in hub). Serving node is online.
	hub.MarkOnlineForTest(servingID)
	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, "https://acme.invalid/dir")
	cm.ConfigureTesting(nil, 0, nil)

	_ = cm.ReconcileAll(context.Background(), true)

	list, err := cm.ListManaged(context.Background(), &servingID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListManaged: %+v err=%v", list, err)
	}
	mc := list[0]
	if mc.Status != models.ManagedCertRenewalPending {
		t.Fatalf("expected status renewal_pending, got %q", mc.Status)
	}
	if !strings.Contains(mc.LastError, "unreachable") || !strings.Contains(mc.LastError, "edge-offline") {
		t.Fatalf("expected validator-unreachable warning naming validator, got %q", mc.LastError)
	}
	if mc.KeyID != keyID || mc.CertPath == nil || *mc.CertPath != certPath {
		t.Fatal("existing active certificate metadata was clobbered during offline validator renewal")
	}

	// Confirm the serving node still loads the existing certificate in Caddy config.
	in, err := syncSvc.buildInput(context.Background(), servingID)
	if err != nil {
		t.Fatalf("buildInput: %v", err)
	}
	if len(in.ManagedCertificates) != 1 || in.ManagedCertificates[0].KeyID != keyID {
		t.Fatalf("serving node lost its existing certificate during renewal_pending: %+v", in.ManagedCertificates)
	}
}

func TestCertManager_ChallengeCleanedOnACMEFailure(t *testing.T) {
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 33
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-fail", "203.0.113.30")
	servingID := insertNamedServer(t, serverSvc, "internal-fail", "10.20.30.80")
	if _, err := db.Exec(`UPDATE server_config_state SET applied_revision = desired_revision, status = 'applied' WHERE server_id = ?`, validatorID); err != nil {
		t.Fatal(err)
	}
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
	}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["fail.example.com"]', '10.20.30.90', 8080, 1, 1, 'proxy_host_3')`, servingID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var actions []string
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("role") {
		case "validator":
			hub.ServeWS(validatorID, w, r, nil)
		case "serving":
			hub.ServeWS(servingID, w, r, nil)
		}
	}))
	defer wsServer.Close()
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	valConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=validator", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer valConn.Close()
	go func() {
		for {
			var msg agent.Message
			if err := valConn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind == agent.KindACMEChallenge {
				var p agent.ACMEChallengePayload
				_ = json.Unmarshal(msg.Payload, &p)
				mu.Lock()
				actions = append(actions, p.Action)
				mu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, CommandKind: msg.Kind, Success: true,
				})
				_ = valConn.WriteJSON(reply)
			}
		}
	}()

	srvConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=serving", nil)
	if err != nil {
		t.Fatal(err)
	}
	servingDone := make(chan struct{})
	defer stopFakeAgent(srvConn, servingDone)
	go func() {
		defer close(servingDone)
		for {
			var msg agent.Message
			if err := srvConn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind == agent.KindGenerateCSR {
				var p agent.GenerateCSRPayload
				_ = json.Unmarshal(msg.Payload, &p)
				_, csrPEM, _ := certstore.GenerateCSR(p.Domains)
				reply, _ := agent.NewMessage(agent.KindCSRResult, agent.CSRResultPayload{
					CommandID: msg.ID, KeyID: p.KeyID, CSRPEM: csrPEM, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			}
		}
	}()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if hub.IsOnline(validatorID) && hub.IsOnline(servingID) {
			break
		}
	}

	acmeSrv := newMockACMEServer(t, nil)
	acmeSrv.failValidation = true
	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 0, nil)

	if err := cm.ReconcileAll(context.Background(), true); err == nil {
		t.Fatal("expected ReconcileAll to fail when ACME rejects validation")
	}
	if rem := cm.ActiveChallenges(validatorID); len(rem) != 0 {
		t.Fatalf("expected 0 active challenges after failed order, got %+v", rem)
	}
	mu.Lock()
	got := append([]string(nil), actions...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "present" || got[1] != "clean" {
		t.Fatalf("expected [present clean] on validator despite ACME failure, got %v", got)
	}
}

func TestCertManager_ACMEEnvironmentClassification(t *testing.T) {
	tests := []struct {
		dir  string
		want string
	}{
		{"https://acme-v02.api.letsencrypt.org/directory", "production"},
		{"https://acme-staging-v02.api.letsencrypt.org/directory", "staging"},
		{"https://pebble.internal:14000/dir", "custom"},
	}
	for _, tc := range tests {
		cm := NewCertManagerService(nil, nil, nil, nil, nil, certstore.Store{}, tc.dir)
		env := cm.ACMEEnvironment()
		if env.Environment != tc.want || env.DirectoryURL != tc.dir {
			t.Fatalf("ACMEEnvironment(%q) = %+v, want env=%q", tc.dir, env, tc.want)
		}
	}
}

func TestCertManager_MissingKeySelfHealingAndReissue(t *testing.T) {
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 44
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-heal", "203.0.113.40")
	servingID := insertNamedServer(t, serverSvc, "internal-heal", "10.20.30.91")
	if _, err := db.Exec(`UPDATE server_config_state SET applied_revision = desired_revision, status = 'applied' WHERE server_id = ?`, validatorID); err != nil {
		t.Fatal(err)
	}
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
	}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["heal.example.com"]', '10.20.30.92', 8080, 1, 1, 'proxy_host_heal')`, servingID); err != nil {
		t.Fatal(err)
	}

	// Seed an active managed cert whose key is missing on the serving node.
	lostKeyID, _ := certstore.NewKeyID()
	oldCertPEM, _ := acceptanceCertificatePair(t, "heal.example.com", time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	oldCertPath, err := store.SaveManagedCert(1, lostKeyID, oldCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	expStr := time.Now().UTC().Add(60 * 24 * time.Hour).Format(time.RFC3339)
	renewStr := time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	if _, err := db.Exec(`
		INSERT INTO managed_certificates (id, server_id, subject_key, domain, domain_names, issued_domains, key_id, cert_path, expires_at, renew_after, status)
		VALUES (1, ?, 'domain:heal.example.com', 'heal.example.com', '["heal.example.com"]', '["heal.example.com"]', ?, ?, ?, ?, 'active')`,
		servingID, lostKeyID, oldCertPath, expStr, renewStr); err != nil {
		t.Fatal(err)
	}

	var valMu sync.Mutex
	validatorChallenges := map[string]string{}
	servingKeyDir := t.TempDir()
	servingRuntimeDir := t.TempDir()
	var syncErrReported bool
	reissuedApplied := make(chan struct{}, 2)

	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("role") {
		case "validator":
			hub.ServeWS(validatorID, w, r, nil)
		case "serving":
			hub.ServeWS(servingID, w, r, nil)
		}
	}))
	defer wsServer.Close()
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	valConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=validator", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer valConn.Close()
	go func() {
		for {
			var msg agent.Message
			if err := valConn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind == agent.KindACMEChallenge {
				var p agent.ACMEChallengePayload
				_ = json.Unmarshal(msg.Payload, &p)
				valMu.Lock()
				if p.Action == "present" {
					validatorChallenges[p.Host+"/"+p.Token] = p.KeyAuth
				} else {
					delete(validatorChallenges, p.Host+"/"+p.Token)
				}
				valMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, CommandKind: msg.Kind, Success: true,
				})
				_ = valConn.WriteJSON(reply)
			}
		}
	}()

	srvConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=serving", nil)
	if err != nil {
		t.Fatal(err)
	}
	servingDone := make(chan struct{})
	defer stopFakeAgent(srvConn, servingDone)
	go func() {
		defer close(servingDone)
		for {
			var msg agent.Message
			if err := srvConn.ReadJSON(&msg); err != nil {
				return
			}
			switch msg.Kind {
			case agent.KindGenerateCSR:
				var p agent.GenerateCSRPayload
				_ = json.Unmarshal(msg.Payload, &p)
				keyPEM, csrPEM, _ := certstore.GenerateCSR(p.Domains)
				_, _ = certstore.SaveLocalManagedKey(servingKeyDir, p.KeyID, keyPEM)
				reply, _ := agent.NewMessage(agent.KindCSRResult, agent.CSRResultPayload{
					CommandID: msg.ID, KeyID: p.KeyID, CSRPEM: csrPEM, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			case agent.KindConfigFullSync:
				var p agent.ConfigFullSyncPayload
				_ = json.Unmarshal(msg.Payload, &p)
				var missing []string
				var mats []certstore.Material
				for _, c := range p.Certs {
					keyPEM, loadErr := certstore.LoadLocalManagedKey(servingKeyDir, c.ManagedKeyID)
					if loadErr != nil {
						missing = append(missing, c.ManagedKeyID)
						continue
					}
					mats = append(mats, certstore.Material{
						ID: c.CertID, Provenance: certstore.ProvenanceManaged, KeyID: c.ManagedKeyID,
						Pair: certstore.Pair{Certificate: c.CertPEM, Key: keyPEM},
					})
				}
				if len(missing) > 0 {
					syncErrReported = true
					reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
						CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind,
						Success: false, Error: "missing key", ErrorCode: agent.ErrCodeMissingManagedKey,
						MissingManagedKeyIDs: missing,
					})
					_ = srvConn.WriteJSON(reply)
					continue
				}
				if len(mats) > 0 {
					if _, _, err := certstore.StageConfig(p.Config, mats, servingRuntimeDir); err != nil {
						t.Errorf("StageConfig: %v", err)
					}
					select {
					case reissuedApplied <- struct{}{}:
					default:
					}
				}
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			}
		}
	}()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if hub.IsOnline(validatorID) && hub.IsOnline(servingID) {
			break
		}
	}

	acmeSrv := newMockACMEServer(t, func(host, token string) (string, bool) {
		valMu.Lock()
		defer valMu.Unlock()
		ka, ok := validatorChallenges[host+"/"+token]
		return ka, ok
	})
	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 0, nil)
	cm.pruneGrace = 0

	// Pushing the stale cert triggers missing_managed_key -> automatic reset to
	// pending and a recovery sync so unaffected hosts apply immediately.
	if err := syncSvc.SyncServer(context.Background(), servingID); err != nil {
		t.Fatalf("initial SyncServer: %v", err)
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(15 * time.Millisecond) {
		row, err := cm.loadManagedRowByID(context.Background(), 1)
		state, stErr := syncSvc.State(context.Background(), servingID)
		if err == nil && row != nil && row.Status == models.ManagedCertPending && row.KeyID == "" &&
			stErr == nil && state.Status == "applied" && state.AppliedRevision == state.DesiredRevision {
			break
		}
	}
	if !syncErrReported {
		t.Fatal("expected serving agent to report missing_managed_key")
	}
	row, err := cm.loadManagedRowByID(context.Background(), 1)
	if err != nil || row == nil || row.Status != models.ManagedCertPending || row.KeyID != "" {
		t.Fatalf("expected controller to reset missing-key cert to pending, got %+v err=%v", row, err)
	}
	state, err := syncSvc.State(context.Background(), servingID)
	if err != nil || state.Status != "applied" || state.AppliedRevision != state.DesiredRevision {
		t.Fatalf("expected recovery sync to apply cleanly after resetting missing key, got %+v err=%v", state, err)
	}

	// Now ReconcileAll re-issues with a fresh key and pushes to the serving node.
	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("ReconcileAll self-heal: %v", err)
	}
	select {
	case <-reissuedApplied:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for self-healed cert sync")
	}
	healed, err := cm.loadManagedRowByID(context.Background(), 1)
	if err != nil || healed.Status != models.ManagedCertActive || healed.KeyID == "" || healed.KeyID == lostKeyID {
		t.Fatalf("expected freshly issued active cert with new keyID, got %+v", healed)
	}

	// Explicit Reissue rotates to yet another fresh keyID and audits the action.
	if _, err := db.Exec(`INSERT INTO users (id, email, name, password_hash, role) VALUES (1, 'admin@example.com', 'Admin', 'x', 'admin')`); err != nil {
		t.Fatal(err)
	}
	actorID := int64(1)
	rotated, err := cm.Reissue(context.Background(), &actorID, 1, "192.0.2.88")
	if err != nil {
		t.Fatalf("Reissue: %v", err)
	}
	if rotated.Status != models.ManagedCertActive || rotated.KeyID == healed.KeyID {
		t.Fatalf("expected Reissue to rotate keyID, old=%q new=%q status=%q", healed.KeyID, rotated.KeyID, rotated.Status)
	}
	var auditCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='reissue' AND resource_type='managed_certificate' AND resource_id=1`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected 1 reissue audit entry, got %d err=%v", auditCount, err)
	}
}

func TestCertManager_FreshValidatorStartupFallback(t *testing.T) {
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 55
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-fresh", "203.0.113.50")
	servingID := insertNamedServer(t, serverSvc, "internal-fresh", "10.20.30.95")
	// Leave validator at applied_revision = 0 to simulate a freshly connected validator.
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
	}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["fresh.example.com"]', '10.20.30.96', 8080, 1, 1, 'proxy_host_fresh')`, servingID); err != nil {
		t.Fatal(err)
	}

	var valMu sync.Mutex
	validatorChallenges := map[string]string{}
	var fullSyncCount int

	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("role") {
		case "validator":
			hub.ServeWS(validatorID, w, r, nil)
		case "serving":
			hub.ServeWS(servingID, w, r, nil)
		}
	}))
	defer wsServer.Close()
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	valConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=validator", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer valConn.Close()
	go func() {
		for {
			var msg agent.Message
			if err := valConn.ReadJSON(&msg); err != nil {
				return
			}
			switch msg.Kind {
			case agent.KindConfigFullSync:
				var p agent.ConfigFullSyncPayload
				_ = json.Unmarshal(msg.Payload, &p)
				var cfg caddy.Config
				_ = json.Unmarshal(p.Config, &cfg)
				var httpApp caddy.HTTPApp
				_ = json.Unmarshal(cfg.Apps["http"], &httpApp)
				valMu.Lock()
				fullSyncCount++
				validatorChallenges = map[string]string{}
				for _, r := range httpApp.Servers["http"].Routes {
					if strings.HasPrefix(r.ID, "acme_challenge_") && len(r.Match) == 1 && len(r.Match[0].Host) == 1 && len(r.Handle) == 1 {
						token := strings.TrimPrefix(r.ID, "acme_challenge_")
						validatorChallenges[r.Match[0].Host[0]+"/"+token] = r.Handle[0].Body
					}
				}
				valMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
				})
				_ = valConn.WriteJSON(reply)
			case agent.KindACMEChallenge:
				var p agent.ACMEChallengePayload
				_ = json.Unmarshal(msg.Payload, &p)
				valMu.Lock()
				if p.Action == "clean" {
					delete(validatorChallenges, p.Host+"/"+p.Token)
				}
				valMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, CommandKind: msg.Kind, Success: true,
				})
				_ = valConn.WriteJSON(reply)
			}
		}
	}()

	srvConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=serving", nil)
	if err != nil {
		t.Fatal(err)
	}
	servingDone := make(chan struct{})
	defer stopFakeAgent(srvConn, servingDone)
	go func() {
		defer close(servingDone)
		for {
			var msg agent.Message
			if err := srvConn.ReadJSON(&msg); err != nil {
				return
			}
			switch msg.Kind {
			case agent.KindGenerateCSR:
				var p agent.GenerateCSRPayload
				_ = json.Unmarshal(msg.Payload, &p)
				_, csrPEM, _ := certstore.GenerateCSR(p.Domains)
				reply, _ := agent.NewMessage(agent.KindCSRResult, agent.CSRResultPayload{
					CommandID: msg.ID, KeyID: p.KeyID, CSRPEM: csrPEM, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			case agent.KindConfigFullSync:
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			}
		}
	}()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if hub.IsOnline(validatorID) && hub.IsOnline(servingID) {
			break
		}
	}

	acmeSrv := newMockACMEServer(t, func(host, token string) (string, bool) {
		valMu.Lock()
		defer valMu.Unlock()
		ka, ok := validatorChallenges[host+"/"+token]
		return ka, ok
	})
	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 0, nil)

	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("ReconcileAll with fresh validator: %v", err)
	}
	valMu.Lock()
	syncs := fullSyncCount
	remaining := len(validatorChallenges)
	valMu.Unlock()
	if syncs == 0 {
		t.Fatal("expected Present to fall back to ConfigFullSync for validator with applied_revision == 0")
	}
	if remaining != 0 || len(cm.ActiveChallenges(validatorID)) != 0 {
		t.Fatalf("expected challenge cleanup after fallback issuance, remaining=%d", remaining)
	}
}

func TestCertManager_PerHostSANIssuanceAndZeroDowntimeDrift(t *testing.T) {
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 66
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-san", "203.0.113.60")
	servingID := insertNamedServer(t, serverSvc, "internal-san", "10.20.30.97")
	if _, err := db.Exec(`UPDATE server_config_state SET applied_revision = desired_revision, status = 'applied' WHERE server_id = ?`, validatorID); err != nil {
		t.Fatal(err)
	}
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
		TLSCertGrouping:   models.TLSCertGroupingPerHost,
	}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_hosts (id, server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (10, ?, '["www.example.com","app.example.com"]', '10.20.30.98', 8080, 1, 1, 'proxy_host_10')`, servingID); err != nil {
		t.Fatal(err)
	}

	var valMu sync.Mutex
	validatorChallenges := map[string]string{}
	servingKeyDir := t.TempDir()
	servingRuntimeDir := t.TempDir()

	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("role") {
		case "validator":
			hub.ServeWS(validatorID, w, r, nil)
		case "serving":
			hub.ServeWS(servingID, w, r, nil)
		}
	}))
	defer wsServer.Close()
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	valConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=validator", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer valConn.Close()
	go func() {
		for {
			var msg agent.Message
			if err := valConn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind == agent.KindACMEChallenge {
				var p agent.ACMEChallengePayload
				_ = json.Unmarshal(msg.Payload, &p)
				valMu.Lock()
				if p.Action == "present" {
					validatorChallenges[p.Host+"/"+p.Token] = p.KeyAuth
				} else {
					delete(validatorChallenges, p.Host+"/"+p.Token)
				}
				valMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, CommandKind: msg.Kind, Success: true,
				})
				_ = valConn.WriteJSON(reply)
			}
		}
	}()

	srvConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=serving", nil)
	if err != nil {
		t.Fatal(err)
	}
	servingDone := make(chan struct{})
	defer stopFakeAgent(srvConn, servingDone)
	go func() {
		defer close(servingDone)
		for {
			var msg agent.Message
			if err := srvConn.ReadJSON(&msg); err != nil {
				return
			}
			switch msg.Kind {
			case agent.KindGenerateCSR:
				var p agent.GenerateCSRPayload
				_ = json.Unmarshal(msg.Payload, &p)
				keyPEM, csrPEM, _ := certstore.GenerateCSR(p.Domains)
				_, _ = certstore.SaveLocalManagedKey(servingKeyDir, p.KeyID, keyPEM)
				reply, _ := agent.NewMessage(agent.KindCSRResult, agent.CSRResultPayload{
					CommandID: msg.ID, KeyID: p.KeyID, CSRPEM: csrPEM, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			case agent.KindConfigFullSync:
				var p agent.ConfigFullSyncPayload
				_ = json.Unmarshal(msg.Payload, &p)
				var mats []certstore.Material
				for _, c := range p.Certs {
					keyPEM, err := certstore.LoadLocalManagedKey(servingKeyDir, c.ManagedKeyID)
					if err != nil {
						t.Errorf("load node-local key: %v", err)
						return
					}
					mats = append(mats, certstore.Material{
						ID: c.CertID, Provenance: certstore.ProvenanceManaged, KeyID: c.ManagedKeyID,
						Pair: certstore.Pair{Certificate: c.CertPEM, Key: keyPEM},
					})
				}
				if _, _, err := certstore.StageConfig(p.Config, mats, servingRuntimeDir); err != nil {
					t.Errorf("StageConfig: %v", err)
				}
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			}
		}
	}()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if hub.IsOnline(validatorID) && hub.IsOnline(servingID) {
			break
		}
	}

	acmeSrv := newMockACMEServer(t, func(host, token string) (string, bool) {
		valMu.Lock()
		defer valMu.Unlock()
		ka, ok := validatorChallenges[host+"/"+token]
		return ka, ok
	})
	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 0, nil)

	// 1. Initial per-host issuance produces ONE shared 2-SAN certificate.
	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("ReconcileAll initial SAN: %v", err)
	}
	list, err := cm.ListManaged(context.Background(), &servingID)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 shared SAN cert for host, got %+v err=%v", list, err)
	}
	mc := list[0]
	if mc.SubjectKey != "proxy_host:10" || mc.Status != models.ManagedCertActive {
		t.Fatalf("unexpected SAN cert metadata: %+v", mc)
	}
	if len(mc.IssuedDomains) != 2 || mc.IssuedDomains[0] != "app.example.com" || mc.IssuedDomains[1] != "www.example.com" {
		t.Fatalf("expected sorted 2-SAN issued_domains, got %v", mc.IssuedDomains)
	}

	// 2. Add a 3rd domain whose validation fails -> existing 2-SAN cert keeps
	// serving without breaking Caddy sync, while status degrades to renewal_pending.
	if _, err := db.Exec(`UPDATE proxy_hosts SET domain_names = '["www.example.com","app.example.com","broken.example.com"]' WHERE id = 10`); err != nil {
		t.Fatal(err)
	}
	acmeSrv.mu.Lock()
	acmeSrv.failDomain = "broken.example.com"
	acmeSrv.mu.Unlock()
	if err := cm.ReconcileAll(context.Background(), true); err == nil {
		t.Fatal("expected ReconcileAll to report failure when new SAN fails validation")
	}
	list, _ = cm.ListManaged(context.Background(), &servingID)
	if len(list) != 1 || list[0].Status != models.ManagedCertRenewalPending || len(list[0].IssuedDomains) != 2 || len(list[0].DomainNames) != 3 {
		t.Fatalf("expected renewal_pending with 2 issued / 3 desired SANs, got %+v", list[0])
	}
	// Verify Caddy sync still validates & prepares the existing 2-SAN cert cleanly!
	in, err := syncSvc.buildInput(context.Background(), servingID)
	if err != nil {
		t.Fatalf("buildInput during SAN drift: %v", err)
	}
	if _, _, err := syncSvc.prepareCertificates(in, agentCertDir, false); err != nil {
		t.Fatalf("prepareCertificates should keep serving existing 2-SAN cert during SAN drift: %v", err)
	}

	// 3. Fix broken.example.com -> re-issuance succeeds with all 3 SANs.
	acmeSrv.mu.Lock()
	acmeSrv.failDomain = ""
	acmeSrv.mu.Unlock()
	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("ReconcileAll after fixing SAN: %v", err)
	}
	list, _ = cm.ListManaged(context.Background(), &servingID)
	if len(list) != 1 || list[0].Status != models.ManagedCertActive || len(list[0].IssuedDomains) != 3 {
		t.Fatalf("expected active 3-SAN cert, got %+v", list[0])
	}
}

// setupRemoteLocalFixture wires a remote-mode local serving server validated by
// an online remote validator WebSocket agent so ACME hardening tests can drive
// orders without spinning up a real Caddy process.
func setupRemoteLocalFixture(t *testing.T, grouping string) (*CertManagerService, *mockACMEServer, *int, *time.Time, func() []string) {
	t.Helper()
	db := testDB(t)
	var encKey [32]byte
	encKey[0] = 77
	store := certstore.Store{Root: t.TempDir(), Key: encKey}
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, nil, hub, "test")
	syncSvc.ConfigureCertificates(store, t.TempDir())

	serverSvc := NewServerService(db, NewAuditService(db), hub, nil, nil, encKey, "", "")
	validatorID := insertNamedServer(t, serverSvc, "edge-val", "203.0.113.77")
	if _, err := db.Exec(`UPDATE server_config_state SET applied_revision = desired_revision, status = 'applied' WHERE server_id = ?`, validatorID); err != nil {
		t.Fatal(err)
	}
	servingID := insertNamedServer(t, serverSvc, "internal-srv", "10.20.30.77")
	if err := serverSvc.SetTLSValidation(context.Background(), nil, servingID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &validatorID,
		TLSCertGrouping:   grouping,
	}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}

	var valMu sync.Mutex
	challenges := map[string]string{}
	servingKeyDir := t.TempDir()
	csrRequests := 0

	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("role") {
		case "validator":
			hub.ServeWS(validatorID, w, r, nil)
		case "serving":
			hub.ServeWS(servingID, w, r, nil)
		}
	}))
	t.Cleanup(wsServer.Close)
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")

	valConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=validator", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = valConn.Close() })
	go func() {
		for {
			var msg agent.Message
			if err := valConn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind == agent.KindACMEChallenge {
				var p agent.ACMEChallengePayload
				_ = json.Unmarshal(msg.Payload, &p)
				valMu.Lock()
				if p.Action == "present" {
					challenges[p.Host+"/"+p.Token] = p.KeyAuth
				} else {
					delete(challenges, p.Host+"/"+p.Token)
				}
				valMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, CommandKind: msg.Kind, Success: true,
				})
				_ = valConn.WriteJSON(reply)
			}
		}
	}()

	var csrMu sync.Mutex
	var csrKeys []string
	srvConn, _, err := websocket.DefaultDialer.Dial(wsURL+"?role=serving", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvConn.Close() })
	go func() {
		for {
			var msg agent.Message
			if err := srvConn.ReadJSON(&msg); err != nil {
				return
			}
			switch msg.Kind {
			case agent.KindGenerateCSR:
				var p agent.GenerateCSRPayload
				_ = json.Unmarshal(msg.Payload, &p)
				keyPEM, csrPEM, _ := certstore.GenerateCSR(p.Domains)
				_, _ = certstore.SaveLocalManagedKey(servingKeyDir, p.KeyID, keyPEM)
				csrMu.Lock()
				csrRequests++
				csrKeys = append(csrKeys, p.KeyID)
				csrMu.Unlock()
				reply, _ := agent.NewMessage(agent.KindCSRResult, agent.CSRResultPayload{
					CommandID: msg.ID, KeyID: p.KeyID, CSRPEM: csrPEM, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			case agent.KindConfigFullSync:
				reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
					CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
				})
				_ = srvConn.WriteJSON(reply)
			}
		}
	}()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if hub.IsOnline(validatorID) && hub.IsOnline(servingID) {
			break
		}
	}

	acmeSrv := newMockACMEServer(t, func(host, token string) (string, bool) {
		valMu.Lock()
		defer valMu.Unlock()
		ka, ok := challenges[host+"/"+token]
		return ka, ok
	})
	now := time.Now().UTC().Truncate(time.Second)
	cm := NewCertManagerService(db, hub, syncSvc, nil, NewAuditService(db), store, acmeSrv.directoryURL())
	cm.ConfigureTesting(acmeSrv.srv.Client(), 5*time.Minute, func() time.Time { return now })

	return cm, acmeSrv, &csrRequests, &now, func() []string {
		csrMu.Lock()
		defer csrMu.Unlock()
		return append([]string(nil), csrKeys...)
	}
}

func TestCertManager_RateLimitBackoffAndGlobalPause(t *testing.T) {
	cm, acmeSrv, _, now, _ := setupRemoteLocalFixture(t, models.TLSCertGroupingPerDomain)
	var servingID int64
	if err := cm.db.QueryRow(`SELECT id FROM servers WHERE tls_validation_mode = 'remote'`).Scan(&servingID); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["a.example.com","b.example.com"]', '10.20.30.80', 8080, 1, 1, 'proxy_rl')`, servingID); err != nil {
		t.Fatal(err)
	}

	// 1. Global HTTP 429 on /new-order with Retry-After: 7200 pauses the entire
	// pass after the first domain so b.example.com is not attempted at all.
	acmeSrv.mu.Lock()
	acmeSrv.rateLimitOrders = true
	acmeSrv.rateLimitRetrySec = 7200
	acmeSrv.mu.Unlock()

	if err := cm.ReconcileAll(context.Background(), false); err == nil {
		t.Fatal("expected ReconcileAll to fail under HTTP 429")
	}
	list, err := cm.ListManaged(context.Background(), &servingID)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 managed cert rows, got %+v err=%v", list, err)
	}
	if list[0].ConsecutiveFailures != 1 || list[0].NextRetryAt == nil {
		t.Fatalf("expected 1 failure and next_retry_at set on a.example.com, got %+v", list[0])
	}
	retryAt, err := time.Parse(time.RFC3339, *list[0].NextRetryAt)
	if err != nil {
		t.Fatalf("parse next_retry_at: %v", err)
	}
	if retryAt.Sub(*now) < 2*time.Hour {
		t.Fatalf("expected Retry-After >= 2h honored, got %s", retryAt.Sub(*now))
	}
	if list[1].ConsecutiveFailures != 0 {
		t.Fatalf("expected b.example.com to be skipped during global rate-limit pause, got failures=%d", list[1].ConsecutiveFailures)
	}

	// 2. While inside the 2h Retry-After window, a non-forced pass makes zero
	// additional ACME requests.
	reqBefore := acmeSrv.requestCount()
	*now = now.Add(30 * time.Minute)
	if err := cm.ReconcileAll(context.Background(), false); err != nil {
		t.Fatalf("expected paused pass to return nil, got %v", err)
	}
	if acmeSrv.requestCount() != reqBefore {
		t.Fatalf("expected zero ACME requests during global rate-limit pause, got +%d", acmeSrv.requestCount()-reqBefore)
	}

	// 3. After Retry-After expires, test exponential backoff progression on normal
	// validation failures: 5m -> 15m -> 1h.
	acmeSrv.mu.Lock()
	acmeSrv.rateLimitOrders = false
	acmeSrv.failValidation = true
	acmeSrv.mu.Unlock()
	*now = now.Add(2 * time.Hour)
	_ = cm.ReconcileAll(context.Background(), false) // failure #2 on a (15m), #1 on b (5m)
	list, _ = cm.ListManaged(context.Background(), &servingID)
	if list[0].ConsecutiveFailures != 2 {
		t.Fatalf("expected 2 consecutive failures on a.example.com, got %d", list[0].ConsecutiveFailures)
	}
	retry2, _ := time.Parse(time.RFC3339, *list[0].NextRetryAt)
	if got := retry2.Sub(*now); got != 15*time.Minute {
		t.Fatalf("2nd failure backoff = %s, want 15m", got)
	}
	retryB1, _ := time.Parse(time.RFC3339, *list[1].NextRetryAt)
	if got := retryB1.Sub(*now); got != 5*time.Minute {
		t.Fatalf("1st failure backoff on b = %s, want 5m", got)
	}
}

func TestCertManager_PendingCSRReuseAndAuthzDeactivation(t *testing.T) {
	cm, acmeSrv, _, now, getCSRKeys := setupRemoteLocalFixture(t, models.TLSCertGroupingPerHost)
	var servingID int64
	if err := cm.db.QueryRow(`SELECT id FROM servers WHERE tls_validation_mode = 'remote'`).Scan(&servingID); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.db.Exec(`INSERT INTO proxy_hosts (id, server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (42, ?, '["alpha.example.com","beta.example.com","gamma.example.com"]', '10.20.30.81', 8080, 1, 1, 'proxy_san_reuse')`, servingID); err != nil {
		t.Fatal(err)
	}

	// Fail validation on alpha.example.com (first authz in sorted order).
	acmeSrv.mu.Lock()
	acmeSrv.failDomain = "alpha.example.com"
	acmeSrv.mu.Unlock()

	if err := cm.ReconcileAll(context.Background(), false); err == nil {
		t.Fatal("expected first attempt to fail on alpha.example.com")
	}

	// Leftover authorizations (beta + gamma, plus alpha) must be deactivated so
	// pending authzs do not leak against Let's Encrypt's 300-pending cap.
	acmeSrv.mu.Lock()
	deactivated := append([]string(nil), acmeSrv.deactivatedAuthzs...)
	acmeSrv.mu.Unlock()
	if len(deactivated) < 2 {
		t.Fatalf("expected leftover SAN authorizations to be deactivated on abort, got %v", deactivated)
	}
	keysAfterFirst := getCSRKeys()
	if len(keysAfterFirst) != 1 {
		t.Fatalf("expected 1 CSR generated on first attempt, got %d", len(keysAfterFirst))
	}

	// Retry after backoff expires: serving node must NOT be asked for a new CSR;
	// the saved pending key + CSR must be reused.
	*now = now.Add(10 * time.Minute)
	acmeSrv.mu.Lock()
	acmeSrv.failDomain = ""
	acmeSrv.mu.Unlock()

	if err := cm.ReconcileAll(context.Background(), false); err != nil {
		t.Fatalf("expected retry to succeed: %v", err)
	}
	keysAfterRetry := getCSRKeys()
	if len(keysAfterRetry) != 1 {
		t.Fatalf("expected pending CSR/key reuse (still 1 CSR total), got %d CSR requests", len(keysAfterRetry))
	}

	// Verify the active cert uses the reused key ID and cleared pending state.
	var keyID, pendingKeyID string
	var failures int
	if err := cm.db.QueryRow(`SELECT key_id, pending_key_id, consecutive_failures FROM managed_certificates WHERE server_id = ?`, servingID).Scan(&keyID, &pendingKeyID, &failures); err != nil {
		t.Fatal(err)
	}
	if keyID != keysAfterFirst[0] || pendingKeyID != "" || failures != 0 {
		t.Fatalf("expected active key_id=%s with cleared pending state and 0 failures, got key=%s pending=%q failures=%d", keysAfterFirst[0], keyID, pendingKeyID, failures)
	}
}

func TestCertManager_ARIRenewalWithReplaces(t *testing.T) {
	cm, acmeSrv, _, now, _ := setupRemoteLocalFixture(t, models.TLSCertGroupingPerDomain)
	var servingID int64
	if err := cm.db.QueryRow(`SELECT id FROM servers WHERE tls_validation_mode = 'remote'`).Scan(&servingID); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["ari.example.com"]', '10.20.30.82', 8080, 1, 1, 'proxy_ari')`, servingID); err != nil {
		t.Fatal(err)
	}

	// Enable RFC 9773 ARI on mock CA with an initial future window.
	acmeSrv.mu.Lock()
	acmeSrv.enableARI = true
	acmeSrv.ariWindowStart = now.Add(50 * 24 * time.Hour)
	acmeSrv.ariWindowEnd = now.Add(51 * 24 * time.Hour)
	acmeSrv.ariRetrySec = 3600
	acmeSrv.mu.Unlock()

	// 1. Initial issuance registers an anonymous ACME account and records ARI CertID.
	if err := cm.ReconcileAll(context.Background(), true); err != nil {
		t.Fatalf("initial issuance: %v", err)
	}
	var initialARICertID, initialKeyID string
	if err := cm.db.QueryRow(`SELECT key_id, ari_cert_id FROM managed_certificates WHERE server_id = ?`, servingID).Scan(&initialKeyID, &initialARICertID); err != nil {
		t.Fatal(err)
	}
	if initialARICertID == "" || !strings.Contains(initialARICertID, ".") {
		t.Fatalf("expected RFC 9773 ari_cert_id stored after issuance, got %q", initialARICertID)
	}

	// 2. Advance past ARI Retry-After and move the CA's suggestedWindow into the
	// past (simulating an early revocation advisory) -> next pass must poll ARI,
	// pull renew_after forward, and renew immediately with "replaces": initialARICertID.
	*now = now.Add(2 * time.Hour)
	acmeSrv.mu.Lock()
	acmeSrv.ariWindowStart = now.Add(-30 * time.Minute)
	acmeSrv.ariWindowEnd = now.Add(-10 * time.Minute)
	acmeSrv.mu.Unlock()

	if err := cm.ReconcileAll(context.Background(), false); err != nil {
		t.Fatalf("ARI-triggered renewal failed: %v", err)
	}

	acmeSrv.mu.Lock()
	replaces := append([]string(nil), acmeSrv.replacesSeen...)
	acmeSrv.mu.Unlock()

	if len(replaces) != 1 || replaces[0] != initialARICertID {
		t.Fatalf("expected renewal order to send replaces=%q, got %+v", initialARICertID, replaces)
	}
	var newKeyID, newARICertID string
	if err := cm.db.QueryRow(`SELECT key_id, ari_cert_id FROM managed_certificates WHERE server_id = ?`, servingID).Scan(&newKeyID, &newARICertID); err != nil {
		t.Fatal(err)
	}
	if newKeyID == initialKeyID || newARICertID == initialARICertID {
		t.Fatalf("expected ARI renewal to rotate key (%s -> %s) and CertID (%s -> %s)", initialKeyID, newKeyID, initialARICertID, newARICertID)
	}
}
