package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agentconfig"
)

func TestAgentConnectsToControllerWithPrivateCA(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		connections.Add(1)
		conn.Close()
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	tlsConfig, err := agentconfig.Config{ControllerCA: ca}.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}

	a := &agentClient{controllerURL: server.URL, token: "disposable", serverID: 2, caddyAPI: "http://127.0.0.1:1"}
	if err := a.connect(context.Background()); err == nil || connections.Load() != 0 {
		t.Fatalf("agent connected to an untrusted controller: %v", err)
	}
	a.tlsConfig = tlsConfig
	_ = a.connect(context.Background()) // the server hangs up at once
	if connections.Load() != 1 {
		t.Fatal("agent did not trust the configured CA")
	}
}
