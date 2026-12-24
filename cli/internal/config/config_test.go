package config

import (
	"strings"
	"testing"
)

func TestGeneratePasswordEntropyAndClasses(t *testing.T) {
	pw1, err := GeneratePassword(18)
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	pw2, err := GeneratePassword(18)
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	if len(pw1) != 18 {
		t.Fatalf("len=%d, want 18", len(pw1))
	}
	if pw1 == pw2 {
		t.Fatalf("expected unique passwords, got identical %q", pw1)
	}

	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range pw1 {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit || !hasSymbol {
		t.Fatalf("password %q missing character class (upper=%v lower=%v digit=%v symbol=%v)",
			pw1, hasUpper, hasLower, hasDigit, hasSymbol)
	}

	if _, err := GeneratePassword(8); err == nil {
		t.Fatal("expected error for password length < 12")
	}
}

func TestSaveLoadAndRenderEnv(t *testing.T) {
	dir := t.TempDir()
	cfg, err := NewDefault()
	if err != nil {
		t.Fatalf("NewDefault: %v", err)
	}
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !Exists(dir) {
		t.Fatal("Exists() = false after Save")
	}

	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.JWTSecret != cfg.JWTSecret || loaded.InitialPassword != cfg.InitialPassword {
		t.Fatal("loaded secrets do not match saved config")
	}

	env := loaded.RenderEnv()
	for _, want := range []string{
		"SHADOWHORN_PORT=8080",
		"SHADOWHORN_API_PORT=5000",
		"SHADOWHORN_BIND=127.0.0.1",
		"JWT_SECRET=" + cfg.JWTSecret,
		"SHADOWHORN_INIT_PASSWORD=" + cfg.InitialPassword,
	} {
		if !strings.Contains(env, want) {
			t.Errorf("RenderEnv missing %q in:\n%s", want, env)
		}
	}
}

func TestConfigSetAndValidation(t *testing.T) {
	cfg, err := NewDefault()
	if err != nil {
		t.Fatalf("NewDefault: %v", err)
	}

	if err := cfg.Set("port", "9090"); err != nil {
		t.Fatalf("set port: %v", err)
	}
	if cfg.Port != 9090 {
		t.Fatalf("Port=%d, want 9090", cfg.Port)
	}

	if err := cfg.Set("bind_address", "0.0.0.0"); err != nil {
		t.Fatalf("set bind_address: %v", err)
	}
	if got := cfg.UIURL(); got != "http://localhost:9090" {
		t.Fatalf("UIURL=%q, want http://localhost:9090", got)
	}
	if got := cfg.HealthURL(); got != "http://127.0.0.1:5000/api/health" {
		t.Fatalf("HealthURL=%q, want http://127.0.0.1:5000/api/health", got)
	}

	if err := cfg.Set("local_ai", "true"); err != nil {
		t.Fatalf("set local_ai: %v", err)
	}
	if cfg.Workers != 1 || cfg.Timeout < 600 {
		t.Fatalf("local_ai should tune workers=1 timeout>=600, got workers=%d timeout=%d", cfg.Workers, cfg.Timeout)
	}

	// Port collision check
	if err := cfg.Set("api_port", "9090"); err == nil {
		t.Fatal("expected error when port == api_port")
	}
	// Invalid IP check
	if err := cfg.Set("bind_address", "not-an-ip"); err == nil {
		t.Fatal("expected error for invalid bind_address")
	}
	// Unknown key check
	if err := cfg.Set("unknown_key", "1"); err == nil {
		t.Fatal("expected error for unknown key")
	}
}
