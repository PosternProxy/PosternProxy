package main

import (
	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/waf"
	"github.com/rs/zerolog/log"
)

// sendWAFReport tails the local Caddy WAF log and sends new matches on the
// agent connection. The offset advances only after the write succeeds, and
// only this connection goroutine writes the socket.
func (a *agentClient) sendWAFReport(conn *websocket.Conn) {
	path := waf.AgentLogPath()
	offset, err := waf.ReadOffset(path)
	if err != nil {
		log.Warn().Err(err).Msg("read waf log offset")
		return
	}
	matches, next, err := waf.Consume(path, offset, waf.BatchLimit)
	if err != nil {
		log.Warn().Err(err).Msg("read waf log")
		return
	}
	if next == offset {
		return
	}
	if len(matches) == 0 {
		if err := waf.WriteOffset(path, next); err != nil {
			log.Warn().Err(err).Msg("store waf log offset")
		}
		return
	}
	events := make([]agent.WAFEventReport, 0, len(matches))
	for _, match := range matches {
		events = append(events, agent.WAFEventReport{
			ObservedAt: match.ObservedAt,
			Domain:     match.Domain,
			Path:       match.Path,
			RuleID:     match.RuleID,
			Action:     match.Action,
		})
	}
	msg, err := agent.NewMessage(agent.KindWAFReport, agent.WAFReportPayload{Events: events})
	if err != nil {
		return
	}
	if !a.writeMessage(conn, msg) {
		return
	}
	if err := waf.WriteOffset(path, next); err != nil {
		log.Warn().Err(err).Msg("store waf log offset")
	}
}
