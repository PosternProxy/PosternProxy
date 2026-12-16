package services

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/secevent"
)

func nodeBatch(at time.Time) []secevent.Event {
	return []secevent.Event{
		{ObservedAt: at, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Path: "/a", ClientIP: "192.0.2.1"},
		{ObservedAt: at, Category: secevent.CategorySignIn, Outcome: secevent.OutcomeFailed, ClientIP: "192.0.2.2", Reason: "forged"},
		{ObservedAt: at, Category: secevent.CategoryRateLimit, Outcome: secevent.OutcomeDenied, Path: "/r", ClientIP: "192.0.2.3"},
		{ObservedAt: at, Category: secevent.CategoryAgentConnection, Outcome: secevent.OutcomeConnected, Detail: "forged"},
		{ObservedAt: at, Category: secevent.CategoryWAF, Outcome: secevent.OutcomeLogged, Path: "/w", Reason: "WAF", Detail: "rule 942100"},
		{ObservedAt: at, Category: secevent.CategoryCertificate, Outcome: secevent.OutcomeSucceeded, Domain: "cert.example.com"},
	}
}

func categoriesOf(events []SecurityEvent) map[string]int {
	out := map[string]int{}
	for _, event := range events {
		out[event.Category]++
	}
	return out
}

// An edge reports what its own Caddy logged; it must not be able to plant
// controller-only categories such as sign-in or agent connection events.
func TestRecordNodeDropsControllerOnlyCategories(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	svc := NewSecurityEventService(db)
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)

	for _, serverID := range []int64{edgeID, localServerID} {
		if err := svc.RecordNode(ctx, serverID, nodeBatch(at)); err != nil {
			t.Fatal(err)
		}
		got := categoriesOf(listSecurityEvents(t, svc, SecurityEventFilter{ServerID: serverID}))
		for _, category := range []string{secevent.CategorySignIn, secevent.CategoryAgentConnection} {
			if got[category] != 0 {
				t.Errorf("server %d: RecordNode stored %d %s events, want none", serverID, got[category], category)
			}
		}
		for _, category := range []string{secevent.CategoryAccessList, secevent.CategoryRateLimit, secevent.CategoryWAF, secevent.CategoryCertificate} {
			if got[category] != 1 {
				t.Errorf("server %d: RecordNode stored %d %s events, want the rest of the batch kept", serverID, got[category], category)
			}
		}
	}
}

func TestRecordStillStoresControllerOriginCategories(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewSecurityEventService(db)
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	if err := svc.Record(ctx, localServerID, nodeBatch(at)); err != nil {
		t.Fatal(err)
	}
	got := categoriesOf(listSecurityEvents(t, svc, SecurityEventFilter{}))
	for _, category := range []string{secevent.CategorySignIn, secevent.CategoryAgentConnection, secevent.CategoryAccessList} {
		if got[category] != 1 {
			t.Errorf("Record stored %d %s events, want 1", got[category], category)
		}
	}
}

func TestRecordNodeRefusesFutureAndInflatedEvents(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	svc := NewSecurityEventService(db)
	now := time.Now().UTC()
	events := []secevent.Event{
		{ObservedAt: now.AddDate(5, 0, 0), Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Path: "/future"},
		{ObservedAt: now, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Path: "/inflated", Count: secevent.MaxCount + 1},
		{ObservedAt: now.Add(time.Minute), Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Path: "/kept", Count: secevent.MaxCount},
	}
	if err := svc.RecordNode(ctx, edgeID, events); err != nil {
		t.Fatal(err)
	}
	assertSecurityEventPaths(t, listSecurityEvents(t, svc, SecurityEventFilter{ServerID: edgeID}), "/kept")
}

// The controller's own security log is a node log like any edge's. The seclog
// parser cannot express sign-in or agent-connection events, so the wiring is
// checked in the source instead of through a crafted log line.
func TestConsumeLocalLogStoresThroughRecordNode(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "security_event_sources.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "ConsumeLocalLog" {
			body = fn.Body
		}
	}
	if body == nil {
		t.Fatal("ConsumeLocalLog not found")
	}
	calls := selectorCalls(body)
	if calls["Record"] > 0 || calls["RecordNode"] == 0 {
		t.Fatalf("ConsumeLocalLog calls Record %d times and RecordNode %d times; want RecordNode only", calls["Record"], calls["RecordNode"])
	}
}

func selectorCalls(node ast.Node) map[string]int {
	calls := map[string]int{}
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				calls[sel.Sel.Name]++
			}
		}
		return true
	})
	return calls
}
