package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"

	"github.com/posternproxy/posternproxy/internal/probe"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

// ErrAgentOffline is returned by SendAndWait when the target agent is not
// connected or disconnects before replying.
var ErrAgentOffline = errors.New("agent is offline")

type waitKey struct {
	serverID  int64
	commandID string
}

const (
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = (pongWait * 9) / 10
	maxMessageSize = 4 * 1024 * 1024 // 4 MB
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	// Token auth happens before upgrade, so all origins are acceptable here.
	CheckOrigin: func(r *http.Request) bool { return true },
}

// AgentConn represents one connected agent.
type AgentConn struct {
	serverID  int64
	conn      *websocket.Conn
	send      chan Message
	authorize func() bool
	// caps holds the capabilities in the latest status; guarded by Hub.mu.
	caps map[string]bool
}

// Hub is the controller-side registry of connected agents.
// It is safe for concurrent use.
type Hub struct {
	mu      sync.RWMutex
	agents  map[int64]*AgentConn // serverID → connection
	waiters map[waitKey]chan Message

	// onStatus is called when a status message arrives from an agent.
	onStatus func(serverID int64, payload StatusPayload)

	// Every authenticated connection reconciles against durable desired state.
	onConnect        func(serverID int64)
	onCommandResult  func(serverID int64, result CommandResultPayload)
	onTLSReport      func(serverID int64, statuses []probe.TLSStatus)
	onUpstreamReport func(serverID int64, upstreams []probe.UpstreamHealth)
	onWAFReport      func(serverID int64, events []WAFEventReport)
	onSecurity       func(serverID int64, events []secevent.Event)
	onDisconnect     func(serverID int64)
}

func (h *Hub) SetCommandResultHandler(handler func(int64, CommandResultPayload)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onCommandResult = handler
}

func (h *Hub) SetTLSReportHandler(handler func(int64, []probe.TLSStatus)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onTLSReport = handler
}

func (h *Hub) SetUpstreamReportHandler(handler func(int64, []probe.UpstreamHealth)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onUpstreamReport = handler
}

func (h *Hub) SetWAFReportHandler(handler func(int64, []WAFEventReport)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onWAFReport = handler
}

func (h *Hub) SetSecurityReportHandler(handler func(int64, []secevent.Event)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onSecurity = handler
}

// SetDisconnectHandler is called when a server's current connection closes.
// A connection replaced by a newer one for the same server is not reported.
func (h *Hub) SetDisconnectHandler(handler func(int64)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onDisconnect = handler
}

// NewHub creates an empty Hub.
// onStatus is invoked on every heartbeat/status message from any agent.
// onConnect is invoked on every connection.
func NewHub(onStatus func(int64, StatusPayload), onConnect func(int64)) *Hub {
	if onStatus == nil {
		onStatus = func(int64, StatusPayload) {}
	}
	if onConnect == nil {
		onConnect = func(int64) {}
	}
	return &Hub{
		agents:    make(map[int64]*AgentConn),
		waiters:   make(map[waitKey]chan Message),
		onStatus:  onStatus,
		onConnect: onConnect,
	}
}

// ServeWS upgrades an HTTP connection to a WebSocket and registers the agent.
// serverID must have been validated by the caller (token check in handler).
func (h *Hub) ServeWS(serverID int64, w http.ResponseWriter, r *http.Request, authorize func() bool) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Error().Err(err).Int64("server_id", serverID).Msg("ws upgrade failed")
		return
	}

	ac := &AgentConn{
		serverID:  serverID,
		authorize: authorize,
		conn:      conn,
		send:      make(chan Message, 64),
	}

	h.mu.Lock()
	// Close any existing connection for this server before registering the new one.
	if old, ok := h.agents[serverID]; ok {
		old.conn.Close()
	}
	h.agents[serverID] = ac
	h.mu.Unlock()

	log.Info().Int64("server_id", serverID).Msg("agent connected")

	go h.onConnect(serverID)

	go ac.writePump()
	ac.readPump(h)
}

// Send dispatches a message to the agent for the given server.
// The caller retains durable pending work when dispatch fails.
func (h *Hub) Send(serverID int64, msg Message) bool {
	h.mu.RLock()
	ac, ok := h.agents[serverID]
	h.mu.RUnlock()
	if !ok {
		return false
	}
	select {
	case ac.send <- msg:
		return true
	default:
		// The reconciliation worker retries a saturated connection.
		return false
	}
}

// SendAndWait dispatches a command with a non-empty msg.ID to serverID and
// waits for the correlated reply from that same authenticated server.
func (h *Hub) SendAndWait(ctx context.Context, serverID int64, msg Message) (Message, error) {
	if msg.ID == "" {
		return Message{}, errors.New("command id is required")
	}
	key := waitKey{serverID: serverID, commandID: msg.ID}
	ch := make(chan Message, 1)
	h.mu.Lock()
	if h.waiters == nil {
		h.waiters = make(map[waitKey]chan Message)
	}
	h.waiters[key] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if cur, ok := h.waiters[key]; ok && cur == ch {
			delete(h.waiters, key)
		}
		h.mu.Unlock()
	}()
	if !h.Send(serverID, msg) {
		return Message{}, ErrAgentOffline
	}
	select {
	case reply, ok := <-ch:
		if !ok {
			return Message{}, ErrAgentOffline
		}
		return reply, nil
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

func (h *Hub) deliverWaiter(serverID int64, commandID string, msg Message) bool {
	if commandID == "" {
		return false
	}
	key := waitKey{serverID: serverID, commandID: commandID}
	h.mu.Lock()
	ch, ok := h.waiters[key]
	if ok {
		delete(h.waiters, key)
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- msg:
	default:
	}
	return true
}

func (h *Hub) failWaitersLocked(serverID int64) {
	for k, ch := range h.waiters {
		if k.serverID == serverID {
			delete(h.waiters, k)
			close(ch)
		}
	}
}

// HasCapability reports whether the agent connected for serverID reported
// capability in its latest status.
func (h *Hub) HasCapability(serverID int64, capability string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ac, ok := h.agents[serverID]
	return ok && ac.caps[capability]
}

// IsOnline reports whether an agent with serverID is currently connected.
func (h *Hub) IsOnline(serverID int64) bool {
	h.mu.RLock()
	_, ok := h.agents[serverID]
	h.mu.RUnlock()
	return ok
}

func (h *Hub) Disconnect(serverID int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	ac := h.agents[serverID]
	delete(h.agents, serverID)
	h.mu.Unlock()
	if ac != nil && ac.conn != nil {
		ac.conn.Close()
	}
}

// MarkOnlineForTest registers a placeholder AgentConn for the given server so
// IsOnline returns true without requiring a real WebSocket. Tests only.
func (h *Hub) MarkOnlineForTest(serverID int64) {
	h.mu.Lock()
	h.agents[serverID] = &AgentConn{serverID: serverID}
	h.mu.Unlock()
}

// ── per-connection pumps ──────────────────────────────────────────────────────

func (ac *AgentConn) writePump() {
	ticker := time.NewTicker(pingPeriod)
	authority := time.NewTicker(time.Second)
	defer authority.Stop()
	defer func() {
		ticker.Stop()
		ac.conn.Close()
	}()

	for {
		select {
		case <-authority.C:
			if !ac.authorized() {
				return
			}
		case msg, ok := <-ac.send:
			if !ac.authorized() {
				return
			}
			ac.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				ac.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := ac.conn.WriteJSON(msg); err != nil {
				return
			}
		case <-ticker.C:
			ac.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := ac.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (ac *AgentConn) readPump(h *Hub) {
	defer func() {
		h.mu.Lock()
		current := h.agents[ac.serverID] == ac
		if current {
			delete(h.agents, ac.serverID)
			h.failWaitersLocked(ac.serverID)
		}
		onDisconnect := h.onDisconnect
		h.mu.Unlock()
		ac.conn.Close()
		log.Info().Int64("server_id", ac.serverID).Msg("agent disconnected")
		if current && onDisconnect != nil {
			onDisconnect(ac.serverID)
		}
	}()

	ac.conn.SetReadLimit(maxMessageSize)
	ac.conn.SetReadDeadline(time.Now().Add(pongWait))
	ac.conn.SetPongHandler(func(string) error {
		ac.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	for {
		var msg Message
		if err := ac.conn.ReadJSON(&msg); err != nil {
			if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				log.Warn().Err(err).Int64("server_id", ac.serverID).Msg("agent read error")
			}
			return
		}
		if !ac.authorized() {
			return
		}
		h.handleAgentMessage(ac, msg)
	}
}

func (h *Hub) handleAgentMessage(ac *AgentConn, msg Message) {
	switch msg.Kind {
	case KindStatus:
		var p StatusPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			caps := make(map[string]bool, len(p.Capabilities))
			for _, c := range p.Capabilities {
				caps[c] = true
			}
			h.mu.Lock()
			ac.caps = caps
			h.mu.Unlock()
			h.onStatus(ac.serverID, p)
		}
	case KindCommandResult:
		var p CommandResultPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			if h.deliverWaiter(ac.serverID, p.CommandID, msg) {
				return
			}
			h.mu.RLock()
			current := h.agents[ac.serverID] == ac
			handler := h.onCommandResult
			h.mu.RUnlock()
			if current && handler != nil {
				handler(ac.serverID, p)
			}
		}
	case KindCSRResult:
		var p CSRResultPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			h.deliverWaiter(ac.serverID, p.CommandID, msg)
		}
	case KindHealthReport:
		// Could persist metrics; for now just log.
		log.Debug().Int64("server_id", ac.serverID).Msg("health report received")
	case KindTLSReport:
		var p TLSReportPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			h.mu.RLock()
			handler := h.onTLSReport
			h.mu.RUnlock()
			if handler != nil {
				handler(ac.serverID, p.Statuses)
			}
		}
	case KindUpstreamReport:
		var p UpstreamReportPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			h.mu.RLock()
			handler := h.onUpstreamReport
			h.mu.RUnlock()
			if handler != nil {
				handler(ac.serverID, p.Upstreams)
			}
		}
	case KindWAFReport:
		var p WAFReportPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			h.mu.RLock()
			handler := h.onWAFReport
			h.mu.RUnlock()
			if handler != nil {
				handler(ac.serverID, p.Events)
			}
		}
	case KindSecurityReport:
		h.handleSecurityReport(ac.serverID, msg.Payload)
	case KindAccessLogPage:
		// Delivered only to a waiter for this authenticated server; a reply
		// carrying another server's command id matches nothing.
		var p AccessLogPagePayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			h.deliverWaiter(ac.serverID, p.CommandID, msg)
		}
	}
}

// handleSecurityReport passes at most one batch of reported events to the
// handler under the authenticated server id.
func (h *Hub) handleSecurityReport(serverID int64, payload json.RawMessage) {
	var p SecurityReportPayload
	if err := json.Unmarshal(payload, &p); err != nil || len(p.Events) == 0 {
		return
	}
	if len(p.Events) > secevent.BatchLimit {
		p.Events = p.Events[:secevent.BatchLimit]
	}
	h.mu.RLock()
	handler := h.onSecurity
	h.mu.RUnlock()
	if handler != nil {
		handler(serverID, p.Events)
	}
}

func (ac *AgentConn) authorized() bool { return ac.authorize == nil || ac.authorize() }
