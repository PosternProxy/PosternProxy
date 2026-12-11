package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/config"
	"github.com/posternproxy/posternproxy/internal/security"
)

const (
	upgradeAgentSecret = "synthetic-agent-secret"
	upgradePassword    = "synthetic-upgrade-password"
)

// populatedSeed holds rows valid from the v0.1.5-beta schema onward. Secrets and
// certificate paths are bound separately.
const populatedSeed = `
INSERT INTO users(id,email,name,password_hash,role,is_active,created_at) VALUES
	(1,'admin@example.com','Admin',:hash,'admin',1,'2026-10-01 08:00:00'),
	(2,'viewer@example.com','Viewer',:hash,'viewer',1,'2026-10-02 08:00:00'),
	(3,'former@example.com','Former',:hash,'admin',0,'2026-10-03 08:00:00');
INSERT INTO servers(id,name,hostname,agent_token_hash,status,deployment_type,http2_enabled) VALUES
	(2,'edge-a','edge-a.example.com',:agent,'offline','systemd',1),
	(3,'edge-b','edge-b.example.com',:agent,'offline','docker',0);
INSERT INTO certificates(id,name,provider,domain_names,cert_path,key_path,status) VALUES
	(1,'Uploaded','custom','["tls.example.com"]',:cert,:key,'active'),
	(2,'Automatic','auto','["auto.example.com"]',NULL,NULL,'pending');
INSERT INTO access_lists(id,name) VALUES (1,'Office');
INSERT INTO access_list_clients(id,access_list_id,address,directive,sort_order) VALUES
	(1,1,'192.0.2.0/24','allow',0),(2,1,'0.0.0.0/0','deny',1);
INSERT INTO proxy_hosts(id,server_id,domain_names,forward_host,forward_port,http_only,enabled,access_list_id,
	rate_limit_enabled,rate_limit_requests,rate_limit_window,custom_headers,hc_enabled,hc_active_path) VALUES
	(1,1,'["local.example.com"]','198.51.100.10',8001,1,1,NULL,0,100,'1m','[]',0,NULL),
	(2,2,'["app.example.com"]','198.51.100.20',9000,1,1,NULL,0,100,'1m','[]',0,NULL),
	(3,2,'["limited.example.com"]','198.51.100.21',9001,1,1,1,1,25,'2m',
	 '[{"direction":"response","operation":"set","name":"X-Seed","value":"kept"}]',1,'/health'),
	(4,3,'["edge-b-app.example.com"]','198.51.100.30',9100,1,1,NULL,0,100,'1m','[]',0,NULL),
	(5,3,'["disabled.example.com"]','198.51.100.31',9101,1,0,NULL,0,100,'1m','[]',0,NULL);
INSERT INTO proxy_hosts(id,server_id,domain_names,forward_host,forward_port,certificate_id,ssl_forced,hsts_enabled)
	VALUES (6,2,'["tls.example.com"]','198.51.100.22',9002,1,1,1);
INSERT INTO redirection_hosts(id,server_id,domain_names,forward_domain_name,status_code)
	VALUES (1,3,'["old.example.com"]','new.example.com',308);
INSERT INTO dead_hosts(id,server_id,domain_names,status_code,custom_body,http_only)
	VALUES (1,2,'["parked.example.com"]',410,'parked body',1);
INSERT INTO stream_hosts(id,server_id,incoming_port,forward_host,forward_port,protocol)
	VALUES (1,3,15432,'198.51.100.40',5432,'tcp');
INSERT INTO audit_log(id,user_id,action,resource_type,resource_id,details,ip_address,created_at) VALUES
	(1,1,'create','proxy_host',2,'{"forward_port":8999}','192.0.2.1','2026-10-04 08:00:00'),
	(2,1,'update','proxy_host',2,'{"forward_port":9000}','192.0.2.1','2026-10-05 08:00:00'),
	(3,NULL,'delete','user',9,'{}',NULL,'2026-10-06 08:00:00');
INSERT INTO settings(key,value) VALUES ('seeded_setting','kept');
INSERT INTO api_tokens(id,name,token_prefix,token_hash,server_id,created_by) VALUES
	(1,'automation','pp_tok_seed0001',:hash,NULL,1),(2,'edge-a agent','pp_tok_seed0002',:agent,2,1);
INSERT INTO config_history(id,resource_type,resource_id,action,snapshot,created_by,created_at)
	VALUES (1,'proxy_host',2,'update',:snapshot,1,'2026-10-05 08:00:00');
UPDATE proxy_hosts SET caddy_id='proxy_host_' || id;
UPDATE redirection_hosts SET caddy_id='redirection_host_' || id;
UPDATE dead_hosts SET caddy_id='dead_host_' || id;
UPDATE stream_hosts SET caddy_id='stream_host_' || id;
UPDATE server_config_state SET desired_revision=41, applied_revision=41, status='applied' WHERE server_id=2;
UPDATE server_config_state SET desired_revision=58, applied_revision=57, status='queued' WHERE server_id=3;`

func TestPopulatedUpgradePreservesDataAndReconverges(t *testing.T) {
	for _, source := range []struct {
		name, through string
		ntlm          bool
	}{
		{"v0.1.5-beta", "005_agent_revocation.sql", false},
		{"first schema with NTLM", "006_proxy_host_ntlm.sql", true},
	} {
		t.Run(source.name, func(t *testing.T) { runPopulatedUpgrade(t, source.through, source.ntlm) })
	}
}

func runPopulatedUpgrade(t *testing.T, through string, ntlm bool) {
	dir := t.TempDir()
	cfg := upgradeConfig(t, dir)
	seedPopulatedDatabase(t, cfg, through, ntlm)
	before := dumpTables(t, cfg.DBPath, nil)

	controller, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = controller.Close() })
	assertPreserved(t, before, dumpOpenTables(t, controller.DB, before), cfg.EncryptionKey)

	server := httptest.NewServer(controller.Router)
	t.Cleanup(server.Close)
	edgeA, edgeB := connectSyntheticAgent(t, server.URL, 2), connectSyntheticAgent(t, server.URL, 3)
	waitApplied(t, controller.DB, 2, 41)
	waitApplied(t, controller.DB, 3, 58)
	edgeA.expect(t, []string{"app.example.com", "198.51.100.20:9000", "limited.example.com", "tls.example.com", "parked.example.com"},
		[]string{"edge-b-app.example.com", "old.example.com", "local.example.com"})
	edgeB.expect(t, []string{"edge-b-app.example.com", "old.example.com", "198.51.100.40:5432"},
		[]string{"app.example.com\"", "limited.example.com", "tls.example.com", "disabled.example.com", "local.example.com"})
	if got := strings.Contains(edgeA.lastConfig(), "http_ntlm"); got != ntlm {
		t.Fatalf("NTLM transport in applied configuration = %v, want %v", got, ntlm)
	}

	var unrelated int64
	if err := controller.DB.QueryRow(`SELECT desired_revision FROM server_config_state WHERE server_id=3`).Scan(&unrelated); err != nil {
		t.Fatal(err)
	}
	viewer := loginAs(t, server.URL, "viewer@example.com", http.StatusCreated)
	if status := viewer.rollback(t, 1); status != http.StatusForbidden {
		t.Fatalf("viewer rollback returned %d", status)
	}
	loginAs(t, server.URL, "former@example.com", http.StatusForbidden)
	if status := loginAs(t, server.URL, "admin@example.com", http.StatusCreated).rollback(t, 1); status != http.StatusOK {
		t.Fatalf("admin rollback returned %d", status)
	}
	waitApplied(t, controller.DB, 2, 42)
	edgeA.expect(t, []string{"app-before.example.com", "198.51.100.19:8999"}, []string{"app.example.com\"", "198.51.100.20:9000"})
	if got := strings.Contains(edgeA.lastConfig(), "http_ntlm"); got != ntlm {
		t.Fatalf("NTLM transport after rollback = %v, want %v", got, ntlm)
	}
	var after int64
	if err := controller.DB.QueryRow(`SELECT desired_revision FROM server_config_state WHERE server_id=3`).Scan(&after); err != nil || after != unrelated {
		t.Fatalf("rollback changed another server's revision %d -> %d (%v)", unrelated, after, err)
	}
}

func upgradeConfig(t *testing.T, dir string) *config.Config {
	t.Helper()
	caddyAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(caddyAdmin.Close)
	const secret = "synthetic-upgrade-secret"
	return &config.Config{
		ListenAddr: "127.0.0.1:18090", DataDir: dir, DBPath: filepath.Join(dir, "controller.db"),
		CertDir: filepath.Join(dir, "certs"), CertRuntimeDir: filepath.Join(dir, "runtime"),
		CaddyAPI: caddyAdmin.URL, JWTSecret: secret, EncryptionKey: security.DeriveKey(secret),
		LoginRateLimit: 100, APIRateLimit: 1000,
	}
}

func seedPopulatedDatabase(t *testing.T, cfg *config.Config, through string, ntlm bool) {
	t.Helper()
	db, err := sql.Open("sqlite", cfg.DBPath+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.Exec(statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime('now')))`)
	migrations, err := filepath.Glob("../database/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, path := range migrations {
		name := filepath.Base(path)
		if name > through {
			break
		}
		found = name == through
		statements, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(statements))
		exec(`INSERT INTO schema_migrations(version) VALUES (?)`, name)
	}
	if !found {
		t.Fatalf("migration %s is missing", through)
	}

	passwordHash, err := security.BcryptHash(upgradePassword)
	if err != nil {
		t.Fatal(err)
	}
	agentHash, err := security.BcryptHash(upgradeAgentSecret)
	if err != nil {
		t.Fatal(err)
	}
	store := certstore.Store{Root: cfg.CertDir, Key: cfg.EncryptionKey}
	if err := os.MkdirAll(cfg.CertDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, err := store.Save(1, selfSignedPair(t, "tls.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := map[string]any{
		"id": 2, "server_id": 2, "domain_names": []string{"app-before.example.com"}, "forward_scheme": "http",
		"forward_host": "198.51.100.19", "forward_port": 8999, "http_only": true, "enabled": true,
	}
	if ntlm {
		snapshot["ntlm_enabled"] = true
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	exec(populatedSeed, sql.Named("hash", passwordHash), sql.Named("agent", agentHash),
		sql.Named("cert", certPath), sql.Named("key", keyPath), sql.Named("snapshot", string(encoded)))
	if ntlm {
		exec(`UPDATE proxy_hosts SET ntlm_enabled=1 WHERE id=2`)
		exec(`UPDATE server_config_state SET desired_revision=41, applied_revision=41, status='applied' WHERE server_id=2`)
	}
}

func selfSignedPair(t *testing.T, domain string) certstore.Pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return certstore.Pair{
		Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}),
	}
}

type tableDump struct {
	columns []string
	rows    []map[string]any
}

func dumpTables(t *testing.T, path string, only map[string]tableDump) map[string]tableDump {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	return dumpOpenTables(t, db, only)
}

// dumpOpenTables reads every application table, or exactly the tables and
// columns in only when it is given.
func dumpOpenTables(t *testing.T, db *sql.DB, only map[string]tableDump) map[string]tableDump {
	t.Helper()
	names := queryStrings(t, db, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'server_config_state' ORDER BY name`)
	if only != nil {
		names = names[:0]
		for name := range only {
			names = append(names, name)
		}
	}
	result := make(map[string]tableDump)
	for _, name := range names {
		columns := only[name].columns
		if only == nil {
			columns = queryStrings(t, db, `SELECT name FROM pragma_table_info('`+name+`') ORDER BY cid`)
		}
		result[name] = tableDump{columns, queryRows(t, db, name, columns)}
	}
	return result
}

func queryStrings(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return values
}

func queryRows(t *testing.T, db *sql.DB, table string, columns []string) []map[string]any {
	t.Helper()
	rows, err := db.Query(`SELECT ` + strings.Join(columns, ",") + ` FROM ` + table + ` ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []map[string]any
	for rows.Next() {
		values, targets := make([]any, len(columns)), make([]any, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			t.Fatal(err)
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			row[column] = values[i]
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

// assertPreserved requires every seeded row and field to survive. The upgrade is
// allowed to add migrations, and to encrypt configuration history in place.
func assertPreserved(t *testing.T, before, after map[string]tableDump, key [32]byte) {
	t.Helper()
	for table, want := range before {
		got := after[table]
		if table == "schema_migrations" {
			if len(got.rows) <= len(want.rows) {
				t.Errorf("no migration ran: %d then %d", len(want.rows), len(got.rows))
			}
			continue
		}
		identity := want.columns[0]
		surviving := make(map[any]map[string]any, len(got.rows))
		for _, row := range got.rows {
			surviving[row[identity]] = row
		}
		for _, row := range want.rows {
			id := row[identity]
			saved, ok := surviving[id]
			if !ok {
				t.Errorf("%s row %v was lost", table, id)
				continue
			}
			for column, value := range row {
				current := saved[column]
				if table == "config_history" && column == "snapshot" {
					protected, encrypted := strings.CutPrefix(current.(string), "enc:v1:")
					plain, err := security.Decrypt(key, protected)
					if !encrypted || err != nil {
						t.Errorf("configuration history was not encrypted: %v", err)
					}
					current = plain
				}
				if !reflect.DeepEqual(current, value) {
					t.Errorf("%s row %v: %s changed from %v to %v", table, id, column, value, current)
				}
			}
		}
	}
}

func waitApplied(t *testing.T, db *sql.DB, serverID, minimum int64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var desired, applied int64
		var status, detail string
		if err := db.QueryRow(`SELECT desired_revision,applied_revision,status,error FROM server_config_state WHERE server_id=?`, serverID).Scan(&desired, &applied, &status, &detail); err != nil {
			t.Fatal(err)
		}
		if status == "applied" && applied == desired && desired >= minimum {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server %d did not converge: desired %d, applied %d, %s %s", serverID, desired, applied, status, detail)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

type syntheticAgent struct {
	mu     sync.Mutex
	config string
}

// connectSyntheticAgent dials out with the seeded credential and acknowledges
// every configuration it receives.
func connectSyntheticAgent(t *testing.T, controllerURL string, serverID int64) *syntheticAgent {
	t.Helper()
	endpoint := "ws" + strings.TrimPrefix(controllerURL, "http") + "/ws/agent?server_id=" + strconv.FormatInt(serverID, 10)
	conn, response, err := websocket.DefaultDialer.Dial(endpoint, http.Header{"Authorization": {"Bearer " + upgradeAgentSecret}})
	if err != nil {
		t.Fatalf("seeded agent credential for server %d was refused: %v", serverID, err)
	}
	response.Body.Close()
	synthetic := &syntheticAgent{}
	done := make(chan struct{})
	t.Cleanup(func() { conn.Close(); <-done })
	go func() {
		defer close(done)
		for {
			var message agent.Message
			if conn.ReadJSON(&message) != nil {
				return
			}
			if message.Kind != agent.KindConfigFullSync {
				continue
			}
			var payload agent.ConfigFullSyncPayload
			decodeErr := json.Unmarshal(message.Payload, &payload)
			if decodeErr == nil {
				synthetic.mu.Lock()
				synthetic.config = string(payload.Config)
				synthetic.mu.Unlock()
			}
			result, err := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
				CommandID: message.ID, Revision: message.Revision, CommandKind: message.Kind, Success: decodeErr == nil,
			})
			if err != nil || conn.WriteJSON(result) != nil {
				return
			}
		}
	}()
	return synthetic
}

func (a *syntheticAgent) lastConfig() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.config
}

func (a *syntheticAgent) expect(t *testing.T, present, absent []string) {
	t.Helper()
	applied := a.lastConfig()
	for _, value := range present {
		if !strings.Contains(applied, value) {
			t.Errorf("applied configuration lacks %s", value)
		}
	}
	for _, value := range absent {
		if strings.Contains(applied, `"`+value) {
			t.Errorf("applied configuration contains %s", value)
		}
	}
}

type upgradeSession struct {
	client  *http.Client
	baseURL string
	token   string
}

func loginAs(t *testing.T, baseURL, email string, want int) *upgradeSession {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	session := &upgradeSession{client: &http.Client{Jar: jar, Timeout: 10 * time.Second}, baseURL: baseURL}
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, upgradePassword)
	response, err := session.client.Post(baseURL+"/api/auth/login", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		t.Fatalf("login for seeded user %s returned %d, want %d", email, response.StatusCode, want)
	}
	if want == http.StatusCreated {
		var tokens struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(response.Body).Decode(&tokens); err != nil {
			t.Fatal(err)
		}
		session.token = tokens.AccessToken
	}
	return session
}

func (s *upgradeSession) rollback(t *testing.T, historyID int64) int {
	t.Helper()
	send := func(method, path, csrf string) *http.Response {
		request, err := http.NewRequest(method, s.baseURL+path, bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+s.token)
		request.Header.Set("X-CSRF-Token", csrf)
		response, err := s.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response
	}
	seed := send(http.MethodGet, "/api/auth/me", "")
	var csrf string
	for _, cookie := range s.client.Jar.Cookies(seed.Request.URL) {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	return send(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", historyID), csrf).StatusCode
}
