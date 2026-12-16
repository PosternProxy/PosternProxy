package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Agent security reports come from an edge's own Caddy log, so the hub
// handler must store them through RecordNode, which refuses controller-only
// categories. The handler is a closure inside New and cannot be reached
// without a full controller, so the wiring is checked in the source.
func TestSecurityReportHandlerUsesRecordNode(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "app.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "SetSecurityReportHandler" {
			return true
		}
		found = true
		calls := map[string]int{}
		for _, arg := range call.Args {
			ast.Inspect(arg, func(m ast.Node) bool {
				if inner, ok := m.(*ast.CallExpr); ok {
					if s, ok := inner.Fun.(*ast.SelectorExpr); ok {
						calls[s.Sel.Name]++
					}
				}
				return true
			})
		}
		if calls["Record"] > 0 || calls["RecordNode"] == 0 {
			t.Errorf("security report handler calls Record %d times and RecordNode %d times; want RecordNode only",
				calls["Record"], calls["RecordNode"])
		}
		return false
	})
	if !found {
		t.Fatal("SetSecurityReportHandler call not found in app.go")
	}
}
