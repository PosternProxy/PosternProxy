package services

import (
	"context"
	"fmt"

	"github.com/posternproxy/posternproxy/internal/agentconfig"
)

func (s *ServerService) ConfigureControllerCA(path string) { s.controllerCAFile = path }

// controllerCallback returns what an agent needs to reach this controller. It
// runs before any server row or token changes, so a bad setting alters nothing.
func (s *ServerService) controllerCallback() (agentconfig.Config, error) {
	if err := agentconfig.ValidateURL(s.controllerURL); err != nil {
		return agentconfig.Config{}, err
	}
	ca, err := agentconfig.LoadCA(s.controllerCAFile)
	if err != nil {
		return agentconfig.Config{}, err
	}
	return agentconfig.Config{ControllerURL: s.controllerURL, ControllerCA: ca}, nil
}

// RemoteProvisioningReady reports whether this controller can provision remote
// servers at all — i.e. whether POSTERNPROXY_CONTROLLER_URL is a valid callback
// URL. Agents embed that URL to dial back, so when it is missing or malformed
// both automatic SSH installs and manual enrollment are rejected. Single-server
// deployments leave it unset and never reach this path. The reason is empty when
// ready and a user-facing explanation otherwise.
func (s *ServerService) RemoteProvisioningReady() (bool, string) {
	if err := agentconfig.ValidateURL(s.controllerURL); err != nil {
		return false, "Remote provisioning is not configured on this controller. Set POSTERNPROXY_CONTROLLER_URL to the address agents should connect back to (for example wss://controller-host:81 — an absolute URL with a scheme and no path, query or fragment), then restart the controller."
	}
	if _, err := agentconfig.LoadCA(s.controllerCAFile); err != nil {
		return false, "Remote provisioning cannot use POSTERNPROXY_CONTROLLER_CA_FILE: " + err.Error() + "."
	}
	return true, ""
}

func (s *ServerService) AgentCredentials(ctx context.Context, actorID *int64, id int64, ip string) (*agentconfig.Config, error) {
	if id <= 1 {
		return nil, fmt.Errorf("a remote server is required")
	}
	srv, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, ErrServerNotFound
	}
	if run := s.GetProvisionRun(id); run != nil && !run.Done() {
		return nil, ErrProvisioningInProgress
	}
	callback, err := s.controllerCallback()
	if err != nil {
		return nil, err
	}
	token, err := s.tokens.CreateForServer(ctx, id, actorID)
	if err != nil {
		return nil, err
	}
	s.hub.Disconnect(id)
	if _, err := s.db.ExecContext(ctx, `UPDATE server_config_state SET desired_revision=desired_revision+1,status='queued',error='' WHERE server_id=?`, id); err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE servers SET status='pending' WHERE id=?`, id); err != nil {
		return nil, err
	}
	s.audit.Log(ctx, actorID, "rotate_agent_credentials", "server", &id, nil, ip)
	callback.Token, callback.ServerID = token, id
	return &callback, nil
}
