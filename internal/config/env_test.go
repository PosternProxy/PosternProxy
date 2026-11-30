package config_test

import (
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/config"
)

func TestNonSecretEnvOmitsSecrets(t *testing.T) {
	c := &config.Config{JWTSecret: "super-secret-value"}
	for _, e := range c.NonSecretEnv() {
		if strings.Contains(e.Name, "JWT_SECRET") || strings.Contains(e.Name, "ADMIN_") {
			t.Errorf("secret/bootstrap var %q must not appear in NonSecretEnv", e.Name)
		}
		if strings.Contains(e.Value, "super-secret-value") {
			t.Fatal("JWT secret value leaked into NonSecretEnv")
		}
	}
}

func TestNonSecretEnvReportsValueAndOverride(t *testing.T) {
	t.Setenv("POSTERNPROXY_CONTROLLER_URL", "wss://controller.example.com:81")
	c := &config.Config{ControllerURL: "wss://controller.example.com:81", DBPath: "data/posternproxy.db"}

	byName := map[string]config.EnvSetting{}
	for _, e := range c.NonSecretEnv() {
		byName[e.Name] = e
	}

	controller, ok := byName["POSTERNPROXY_CONTROLLER_URL"]
	if !ok {
		t.Fatal("POSTERNPROXY_CONTROLLER_URL missing from NonSecretEnv")
	}
	if controller.Value != "wss://controller.example.com:81" || !controller.Overridden {
		t.Errorf("controller URL = %q overridden=%v, want the set value and overridden=true", controller.Value, controller.Overridden)
	}

	// POSTERNPROXY_DB_PATH is not set in the environment here, so it reports the
	// effective value but marks itself as using the default.
	db, ok := byName["POSTERNPROXY_DB_PATH"]
	if !ok {
		t.Fatal("POSTERNPROXY_DB_PATH missing from NonSecretEnv")
	}
	if db.Overridden {
		t.Error("POSTERNPROXY_DB_PATH should report overridden=false when unset")
	}
}
