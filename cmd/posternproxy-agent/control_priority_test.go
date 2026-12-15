package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
)

func TestDisconnectCancelsConnectionLogWork(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer caddy.Close()
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var status agent.Message
		_ = conn.ReadJSON(&status)
	}))
	defer controller.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := &agentClient{ctx: ctx, controllerURL: controller.URL, caddyAPI: caddy.URL, startedAt: time.Now()}
	_ = client.connect(ctx)
	if ctx.Err() != nil {
		t.Fatal("controller disconnect did not end the connection promptly")
	}
	if client.accessLog == nil {
		t.Fatal("log responder was not initialized")
	}
	select {
	case <-client.accessLog.done:
	default:
		t.Fatal("disconnected log work remained attached to the process context")
	}
}
