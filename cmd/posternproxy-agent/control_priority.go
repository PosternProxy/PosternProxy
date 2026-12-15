package main

import (
	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
)

func (a *agentClient) drainControl(conn *websocket.Conn, pending <-chan agent.Message) bool {
	return agent.DrainControl(pending, func(msg agent.Message) bool {
		a.handleMessage(conn, msg)
		return a.ctx == nil || a.ctx.Err() == nil
	})
}
