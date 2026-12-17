package provisioner

import (
	"strings"
	"testing"
)

func TestDockerAgentEnvironmentCarriesControllerCA(t *testing.T) {
	input := ProvisionInput{ControllerURL: "https://controller.test", AgentToken: "t", ServerID: 2}
	if strings.Contains(dockerAgentEnv(input), "POSTERNPROXY_CONTROLLER_CA") {
		t.Fatal("unset CA written to the container environment")
	}
	input.ControllerCA = []byte("first line\nsecond line\n")
	env := dockerAgentEnv(input)
	if !strings.HasSuffix(env, "\nPOSTERNPROXY_CONTROLLER_CA="+input.agentConfig().EncodedCA()+"\n") || strings.Count(env, "\n") != 4 {
		t.Fatalf("CA is not a single environment line: %q", env)
	}
}
