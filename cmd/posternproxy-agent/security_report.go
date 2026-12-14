package main

import (
	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/rs/zerolog/log"
)

// sendSecurityReport tails the local Caddy security log and sends new events
// on the agent connection, the same way sendWAFReport sends WAF matches. The
// offset advances only after the write succeeds.
func (a *agentClient) sendSecurityReport(conn *websocket.Conn) {
	path := seclog.AgentLogPath()
	offset, err := seclog.ReadOffset(path)
	if err != nil {
		log.Warn().Err(err).Msg("read security log offset")
		return
	}
	events, next, err := seclog.Consume(path, offset, secevent.BatchLimit)
	if err != nil {
		log.Warn().Err(err).Msg("read security log")
		return
	}
	if next == offset {
		return
	}
	if len(events) > 0 {
		msg, err := agent.NewMessage(agent.KindSecurityReport, agent.SecurityReportPayload{Events: events})
		if err != nil || !a.writeMessage(conn, msg) {
			return
		}
	}
	if err := seclog.WriteOffset(path, next); err != nil {
		log.Warn().Err(err).Msg("store security log offset")
	}
}
