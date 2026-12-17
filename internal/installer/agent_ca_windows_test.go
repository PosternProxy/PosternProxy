package installer

import (
	"testing"

	"github.com/posternproxy/posternproxy/internal/agentconfig"
	"github.com/posternproxy/posternproxy/internal/platformservice"
)

func TestWindowsAgentDefinitionSetsAndClearsControllerCA(t *testing.T) {
	_, ca := privateController(t)
	enrollment := &agentconfig.Config{ControllerURL: "https://controller.test", Token: "t", ServerID: 2, ControllerCA: ca}
	definition := platformservice.Definition{Environment: map[string]string{}}
	if err := configureWindowsDefinitionEnv(definition, Options{}, enrollment); err != nil {
		t.Fatal(err)
	}
	if definition.Environment["POSTERNPROXY_CONTROLLER_CA"] != enrollment.EncodedCA() {
		t.Fatal("agent service lost the controller CA")
	}
	enrollment.ControllerCA = nil
	if err := configureWindowsDefinitionEnv(definition, Options{}, enrollment); err != nil {
		t.Fatal(err)
	}
	if _, ok := definition.Environment["POSTERNPROXY_CONTROLLER_CA"]; ok {
		t.Fatal("CA from an earlier enrollment kept")
	}
}
