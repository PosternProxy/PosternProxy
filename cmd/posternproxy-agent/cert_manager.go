package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
	"github.com/rs/zerolog/log"
)

const managedKeyPruneGrace = time.Hour

type missingManagedKeysError struct {
	KeyIDs []string
}

func (e *missingManagedKeysError) Error() string {
	return "missing node-local managed private keys: " + strings.Join(e.KeyIDs, ", ")
}

func (a *agentClient) managedKeyDir() string {
	return envOr("POSTERNPROXY_MANAGED_KEY_DIR", filepath.Join(envOr("POSTERNPROXY_CERT_DIR", "/var/lib/posternproxy-agent/certs"), "managed-keys"))
}

// resolveCertMaterial builds the certstore material manifest for a full sync.
// Custom certificates arrive with both PEMs; managed certificates arrive with
// only the public chain and are paired with the node-local key generated on
// this serving node. When one or more node-local keys are absent (e.g. after a
// reprovision or ephemeral container restart), it returns *missingManagedKeysError
// listing every missing key ID so the controller can re-issue automatically.
func (a *agentClient) resolveCertMaterial(certs []agent.CertFile) ([]certstore.Material, error) {
	material := make([]certstore.Material, 0, len(certs))
	keyDir := a.managedKeyDir()
	var missing []string
	for _, cert := range certs {
		if cert.Provenance == certstore.ProvenanceManaged {
			if len(cert.KeyPEM) > 0 {
				return nil, fmt.Errorf("managed certificate %d unexpectedly carried private key material", cert.CertID)
			}
			keyPEM, err := certstore.LoadLocalManagedKey(keyDir, cert.ManagedKeyID)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					missing = append(missing, cert.ManagedKeyID)
					continue
				}
				return nil, fmt.Errorf("load node-local key for managed certificate %d: %w", cert.CertID, err)
			}
			material = append(material, certstore.Material{
				ID:         cert.CertID,
				Provenance: certstore.ProvenanceManaged,
				KeyID:      cert.ManagedKeyID,
				Pair:       certstore.Pair{Certificate: cert.CertPEM, Key: keyPEM},
			})
			continue
		}
		material = append(material, certstore.Material{
			ID:         cert.CertID,
			Provenance: certstore.ProvenanceCustom,
			Pair:       certstore.Pair{Certificate: cert.CertPEM, Key: cert.KeyPEM},
		})
	}
	if len(missing) > 0 {
		return nil, &missingManagedKeysError{KeyIDs: missing}
	}
	return material, nil
}

// applyConfigFullSync stages certificates, loads Caddy config, and prunes
// retired runtime copies and superseded node-local managed keys.
func (a *agentClient) applyConfigFullSync(p agent.ConfigFullSyncPayload) (success bool, errCode, errMsg string, missingKeys []string) {
	a.logsOff = nil
	material, err := a.resolveCertMaterial(p.Certs)
	if err != nil {
		var missingErr *missingManagedKeysError
		if errors.As(err, &missingErr) {
			log.Warn().Strs("missing_key_ids", missingErr.KeyIDs).Msg("node-local managed keys missing; requesting controller re-issuance")
			return false, agent.ErrCodeMissingManagedKey, "Node-local managed certificate key is missing on this server", missingErr.KeyIDs
		}
		log.Error().Err(err).Msg("resolve required certificates")
		return false, "", "Certificate staging failed", nil
	}
	root := envOr("POSTERNPROXY_CERT_RUNTIME_DIR", waf.RemoteRuntimeRoot)
	config, keep, err := certstore.StageConfig(p.Config, material, root)
	if err != nil {
		log.Error().Err(err).Msg("stage required certificates")
		return false, "", "Certificate staging failed", nil
	}
	if len(p.Ruleset) > 0 {
		dir := waf.Dir(root)
		files, err := rulesetFiles(p.Ruleset)
		if err != nil {
			log.Error().Err(err).Msg("reject waf ruleset")
			return false, "", "Ruleset staging failed", nil
		}
		if err := waf.WriteFiles(dir, files); err != nil {
			log.Error().Err(err).Msg("stage waf ruleset")
			return false, "", "Ruleset staging failed", nil
		}
		config = waf.AlignConfig(config, dir)
	}
	config = waf.AlignLogPath(config, waf.AgentLogPath())
	config = seclog.AlignLogPath(config, seclog.AgentLogPath())
	config = accesslog.AlignLogPath(config, accesslog.AgentLogPath())
	a.logsOff, err = caddy.LoadWithoutUnwritableLogs(config, func(body []byte) error { return a.caddyLoad(body) })
	if err != nil {
		return false, "", err.Error(), nil
	}
	if len(a.logsOff) > 0 {
		log.Warn().Strs("logs", a.logsOff).Msg("Caddy cannot open these log files; configuration applied without them")
	}
	// The config is live; probe the hosts it serves. Keep the manifest
	// even if a later prune step fails — the certificates are serving.
	a.targets = p.Targets
	if err := certstore.PruneRuntime(root, keep); err != nil {
		log.Error().Err(err).Msg("retire inactive certificates")
		return false, "", "Certificate retirement failed", nil
	}
	if err := certstore.PruneLegacy(envOr("POSTERNPROXY_CERT_DIR", "/var/lib/posternproxy-agent/certs")); err != nil {
		log.Error().Err(err).Msg("remove legacy certificate copies")
		return false, "", "Legacy certificate cleanup failed", nil
	}
	a.pruneSupersededManagedKeys(p.Certs, p.RetainManagedKeyIDs)
	return true, "", "", nil
}

func (a *agentClient) pruneSupersededManagedKeys(certs []agent.CertFile, retain []string) {
	keep := make(map[string]bool)
	for _, cert := range certs {
		if cert.Provenance == certstore.ProvenanceManaged && cert.ManagedKeyID != "" {
			keep[cert.ManagedKeyID] = true
		}
	}
	for _, keyID := range retain {
		if keyID != "" {
			keep[keyID] = true
		}
	}
	if err := certstore.PruneLocalManagedKeys(a.managedKeyDir(), keep, managedKeyPruneGrace); err != nil {
		log.Warn().Err(err).Msg("prune superseded node-local managed keys")
	}
}

// handleGenerateCSR generates a fresh ECDSA P-256 private key on this serving
// node, persists it locally under KeyID, and sends only the public PKCS#10 CSR
// back to the controller.
func (a *agentClient) handleGenerateCSR(conn *websocket.Conn, msg agent.Message) {
	reply := agent.CSRResultPayload{CommandID: msg.ID}
	var p agent.GenerateCSRPayload
	if err := json.Unmarshal(msg.Payload, &p); err != nil {
		reply.Error = "invalid CSR request payload"
		a.sendCSRResult(conn, reply)
		return
	}
	reply.KeyID = p.KeyID
	if err := certstore.ValidateKeyID(p.KeyID); err != nil {
		reply.Error = err.Error()
		a.sendCSRResult(conn, reply)
		return
	}
	keyPEM, csrPEM, err := certstore.GenerateCSR(p.Domains)
	if err != nil {
		reply.Error = err.Error()
		a.sendCSRResult(conn, reply)
		return
	}
	if _, err := certstore.SaveLocalManagedKey(a.managedKeyDir(), p.KeyID, keyPEM); err != nil {
		log.Error().Err(err).Str("key_id", p.KeyID).Msg("persist node-local managed key")
		reply.Error = "failed to persist node-local private key"
		a.sendCSRResult(conn, reply)
		return
	}
	reply.CSRPEM = csrPEM
	reply.Success = true
	a.sendCSRResult(conn, reply)
}

func (a *agentClient) sendCSRResult(conn *websocket.Conn, payload agent.CSRResultPayload) {
	msg, err := agent.NewMessage(agent.KindCSRResult, payload)
	if err != nil {
		log.Warn().Err(err).Msg("encode csr result")
		return
	}
	a.writeMessage(conn, msg)
}

// handleACMEChallenge installs or removes a scoped transient HTTP-01 challenge
// route on this validation node's :80 Caddy server.
func (a *agentClient) handleACMEChallenge(raw json.RawMessage) error {
	var p agent.ACMEChallengePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("invalid acme challenge payload")
	}
	switch p.Action {
	case "present":
		route, err := caddy.BuildACMEChallengeRoute(caddy.ACMEChallenge{
			Host:    p.Host,
			Token:   p.Token,
			KeyAuth: p.KeyAuth,
		})
		if err != nil {
			return err
		}
		routeJSON, err := json.Marshal(route)
		if err != nil {
			return fmt.Errorf("marshal challenge route: %w", err)
		}
		_ = a.caddyDeleteByID(route.ID)
		// Caddy's admin API appends on POST whatever the index; only PUT inserts,
		// and the route must precede the :80 HTTPS redirect catch-all.
		return a.caddyRequest(http.MethodPut, "/config/apps/http/servers/http/routes/0", routeJSON)
	case "clean":
		if err := caddy.ValidateACMEToken(p.Token); err != nil {
			return err
		}
		return a.caddyDeleteByID(caddy.ACMEChallengeRouteID(p.Token))
	default:
		return fmt.Errorf("unsupported acme challenge action")
	}
}

func (a *agentClient) caddyDeleteByID(id string) error {
	req, err := http.NewRequestWithContext(a.requestContext(), http.MethodDelete, a.caddyAPI+"/id/"+id, nil)
	if err != nil {
		return err
	}
	resp, err := caddyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy DELETE /id/%s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("caddy DELETE /id/%s: status %d: %s", id, resp.StatusCode, string(b))
	}
	return nil
}
