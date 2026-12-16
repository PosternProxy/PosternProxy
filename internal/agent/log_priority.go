package agent

import (
	"errors"
	"time"
)

var ErrLogQueueFull = errors.New("agent log request queue is full")

type LogQueueStats struct {
	RequestsRefused  uint64 `json:"requests_refused"`
	ResponsesDropped uint64 `json:"responses_dropped"`
}

// DrainControl handles queued commands before a lower-priority log operation.
// An already-started socket write cannot be preempted.
func DrainControl(messages <-chan Message, handle func(Message) bool) bool {
	for {
		select {
		case msg, ok := <-messages:
			if !ok || !handle(msg) {
				return false
			}
		default:
			return true
		}
	}
}

func (h *Hub) dispatch(serverID int64, msg Message) error {
	h.mu.RLock()
	ac := h.agents[serverID]
	h.mu.RUnlock()
	if ac == nil {
		return ErrAgentOffline
	}
	queue := ac.send
	if msg.Kind == KindAccessLogRequest {
		queue = ac.logRequests
	}
	select {
	case queue <- msg:
		return nil
	default:
		if msg.Kind == KindAccessLogRequest {
			ac.logRefused.Add(1)
			return ErrLogQueueFull
		}
		return ErrAgentOffline
	}
}

func (h *Hub) LogQueueStats(serverID int64) LogQueueStats {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if ac := h.agents[serverID]; ac != nil {
		stats := ac.logStats
		stats.RequestsRefused += ac.logRefused.Load()
		return stats
	}
	return LogQueueStats{}
}

func (ac *AgentConn) writeMessage(msg Message) bool {
	if !ac.authorized() {
		return false
	}
	if err := ac.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return false
	}
	return ac.conn.WriteJSON(msg) == nil
}
