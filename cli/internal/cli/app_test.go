package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShadowHorn-io/ShadowHorn/cli/internal/compose"
	"github.com/ShadowHorn-io/ShadowHorn/cli/internal/config"
)

type fakeRuntime struct {
	dockerErr       error
	daemonErr       error
	composeErr      error
	installDockerN  int
	installComposeN int
	startDaemonN    int
	addGroupN       int
	pullCalls       int
	upCalls         int
	downCalls       int
	lastWipe        bool
	restartCalls    int
	resetUser       string
	resetPass       string
	services        []compose.ServiceStatus
}

func (f *fakeRuntime) CheckDockerCLI(context.Context) (string, error) {
	if f.dockerErr != nil {
		return "", f.dockerErr
	}
	return "Docker version 27.0.0", nil
}
func (f *fakeRuntime) CheckDockerDaemon(context.Context) error {
	if f.daemonErr != nil {
		return f.daemonErr
	}
	return f.dockerErr
}
func (f *fakeRuntime) CheckComposeV2(context.Context) (string, error) {
	if f.composeErr != nil {
		return "", f.composeErr
	}
	if f.dockerErr != nil {
		return "", f.dockerErr
	}
	return "2.29.0", nil
}
func (f *fakeRuntime) InstallDocker(context.Context) error {
	f.installDockerN++
	f.dockerErr = nil
	return nil
}
func (f *fakeRuntime) InstallComposeV2Plugin(context.Context) error {
	f.installComposeN++
	f.composeErr = nil
	return nil
}
func (f *fakeRuntime) StartDockerDaemon(context.Context) error {
	f.startDaemonN++
	f.daemonErr = nil
	return nil
}
func (f *fakeRuntime) AddCurrentUserToDockerGroup(context.Context) error {
	f.addGroupN++
	f.daemonErr = nil
	return nil
}
func (f *fakeRuntime) Pull(context.Context, *config.Config) error {
	f.pullCalls++
	return nil
}
func (f *fakeRuntime) Up(context.Context, *config.Config, bool) error {
	f.upCalls++
	return nil
}
func (f *fakeRuntime) Down(_ context.Context, _ *config.Config, wipe bool) error {
	f.downCalls++
	f.lastWipe = wipe
	return nil
}
func (f *fakeRuntime) Restart(context.Context, *config.Config) error {
	f.restartCalls++
	return nil
}
func (f *fakeRuntime) Logs(context.Context, *config.Config, string, bool, int) error { return nil }
func (f *fakeRuntime) Ps(context.Context, *config.Config) ([]compose.ServiceStatus, error) {
	return f.services, nil
}
func (f *fakeRuntime) ResetPasswordInBackend(_ context.Context, _ *config.Config, u, p string) error {
	f.resetUser = u
	f.resetPass = p
	return nil
}

func newTestApp(t *testing.T, rt *fakeRuntime, stdin string) (*App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var out, errOut bytes.Buffer
	app := &App{
		HomeDir: t.TempDir(),
		WorkDir: t.TempDir(),
		Build:   BuildInfo{Version: "v1.1.0-test", Commit: "abc123", BuildDate: "2026-12-24"},
		In:      strings.NewReader(stdin),
		Out:     &out,
		Err:     &errOut,
		RT:      rt,
		HealthFunc: func(context.Context, string) (*compose.HealthResponse, error) {
			return &compose.HealthResponse{Status: "ok", Database: "connected"}, nil
		},
		WaitFunc: func(context.Context, string, time.Duration) (*compose.HealthResponse, error) {
			return &compose.HealthResponse{Status: "ok", Database: "connected"}, nil
		},
		OpenFunc: func(string) error { return nil },
	}
	return app, &out, &errOut
}

func TestSmartLaunchInitThenIdempotentRunning(t *testing.T) {
	rt := &fakeRuntime{}
	// First launch with empty Enter responses accepts all defaults.
	app, out, _ := newTestApp(t, rt, "\n\n\n")
	openedURL := ""
	app.OpenFunc = func(u string) error { openedURL = u; return nil }

	if err := app.Run(context.Background(), nil); err != nil {
		t.Fatalf("first launch failed: %v", err)
	}
	if !config.Exists(app.HomeDir) {
		t.Fatal("expected config to be created on first launch")
	}
	if rt.pullCalls != 1 || rt.upCalls != 1 {
		t.Fatalf("expected pull=1 up=1, got pull=%d up=%d", rt.pullCalls, rt.upCalls)
	}
	if openedURL != "http://127.0.0.1:8080" {
		t.Fatalf("openedURL=%q, want http://127.0.0.1:8080", openedURL)
	}
	if !strings.Contains(out.String(), "ShadowHorn Login Credentials") {
		t.Fatalf("expected credentials box in output:\n%s", out.String())
	}

	// Second launch while already healthy should print running status without calling Up again.
	out.Reset()
	if err := app.Run(context.Background(), nil); err != nil {
		t.Fatalf("second launch failed: %v", err)
	}
	if rt.upCalls != 1 {
		t.Fatalf("expected no duplicate Up when already healthy, got upCalls=%d", rt.upCalls)
	}
	if !strings.Contains(out.String(), "running & healthy") {
		t.Fatalf("expected running status message, got:\n%s", out.String())
	}
}

func TestCredsRevealAndReset(t *testing.T) {
	rt := &fakeRuntime{}
	app, out, _ := newTestApp(t, rt, "")

	if err := app.Run(context.Background(), []string{"init", "--yes", "--no-start"}); err != nil {
		t.Fatalf("init: %v", err)
	}
	cfg, err := config.Load(app.HomeDir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Masked by default
	out.Reset()
	if err := app.Run(context.Background(), []string{"creds"}); err != nil {
		t.Fatalf("creds: %v", err)
	}
	if strings.Contains(out.String(), cfg.InitialPassword) {
		t.Fatal("default `creds` should mask initial password")
	}

	// Revealed with --reveal
	out.Reset()
	if err := app.Run(context.Background(), []string{"creds", "--reveal"}); err != nil {
		t.Fatalf("creds --reveal: %v", err)
	}
	if !strings.Contains(out.String(), cfg.InitialPassword) {
		t.Fatal("`creds --reveal` must display initial password")
	}

	// Reset password
	out.Reset()
	if err := app.Run(context.Background(), []string{"creds", "reset", "--password", "Rotated!Pass2026"}); err != nil {
		t.Fatalf("creds reset: %v", err)
	}
	if rt.resetUser != "shadowhorn" || rt.resetPass != "Rotated!Pass2026" {
		t.Fatalf("unexpected backend reset call: user=%q pass=%q", rt.resetUser, rt.resetPass)
	}
	reloaded, _ := config.Load(app.HomeDir)
	if reloaded.InitialPassword != "Rotated!Pass2026" {
		t.Fatalf("config did not save rotated password")
	}
}

func TestConfigSetAndResetConfirmation(t *testing.T) {
	rt := &fakeRuntime{}
	app, out, _ := newTestApp(t, rt, "nope\n")

	if err := app.Run(context.Background(), []string{"init", "--yes", "--no-start"}); err != nil {
		t.Fatalf("init: %v", err)
	}
	if err := app.Run(context.Background(), []string{"config", "set", "port", "8888"}); err != nil {
		t.Fatalf("config set: %v", err)
	}
	cfg, _ := config.Load(app.HomeDir)
	if cfg.Port != 8888 {
		t.Fatalf("Port=%d, want 8888", cfg.Port)
	}

	// Reset cancelled when confirmation doesn't match 'reset'
	out.Reset()
	if err := app.Run(context.Background(), []string{"reset"}); err != nil {
		t.Fatalf("reset cancel: %v", err)
	}
	if rt.downCalls != 0 {
		t.Fatal("reset should not call Down when cancelled")
	}

	// Reset with --yes wipes volumes
	if err := app.Run(context.Background(), []string{"reset", "--yes"}); err != nil {
		t.Fatalf("reset --yes: %v", err)
	}
	if rt.downCalls != 1 || !rt.lastWipe {
		t.Fatalf("expected Down(wipe=true), got calls=%d wipe=%v", rt.downCalls, rt.lastWipe)
	}
}

func TestDoctorReportsDockerFailure(t *testing.T) {
	rt := &fakeRuntime{dockerErr: errors.New("docker daemon not running")}
	app, out, _ := newTestApp(t, rt, "")

	err := app.Run(context.Background(), []string{"doctor"})
	if err == nil {
		t.Fatal("expected doctor to return error when docker is unavailable")
	}
	if !strings.Contains(out.String(), "[FAIL]") {
		t.Fatalf("expected [FAIL] markers in doctor output:\n%s", out.String())
	}
}

func TestInitAutoBootstrapsMissingComposeAndDocker(t *testing.T) {
	// Case 1: Kali-style host with Docker installed, Compose v2 missing.
	rt := &fakeRuntime{composeErr: errors.New("compose missing")}
	app, _, _ := newTestApp(t, rt, "")

	if err := app.Run(context.Background(), []string{"init", "--yes", "--no-start"}); err != nil {
		t.Fatalf("init with missing compose failed: %v", err)
	}
	if rt.installComposeN != 1 || rt.installDockerN != 0 {
		t.Fatalf("expected installCompose=1 installDocker=0, got %d/%d", rt.installComposeN, rt.installDockerN)
	}

	// Case 2: Fresh host with no Docker, permission error after daemon start, no Compose.
	rt2 := &fakeRuntime{
		dockerErr:  errors.New("docker not installed"),
		daemonErr:  compose.ErrDockerPermissionDenied,
		composeErr: errors.New("compose missing"),
	}
	app2, _, _ := newTestApp(t, rt2, "")
	if err := app2.Run(context.Background(), []string{"init", "--yes", "--no-start"}); err != nil {
		t.Fatalf("init full bootstrap failed: %v", err)
	}
	if rt2.installDockerN != 1 || rt2.addGroupN != 1 || rt2.installComposeN != 1 {
		t.Fatalf("unexpected bootstrap counts: docker=%d group=%d compose=%d",
			rt2.installDockerN, rt2.addGroupN, rt2.installComposeN)
	}

	// Case 3: Declining interactive prompt aborts cleanly without installing.
	rt3 := &fakeRuntime{composeErr: errors.New("compose missing")}
	app3, _, _ := newTestApp(t, rt3, "n\n")
	if err := app3.Run(context.Background(), []string{"init", "--no-start"}); err == nil {
		t.Fatal("expected error when user declines compose install")
	}
	if rt3.installComposeN != 0 {
		t.Fatal("should not install compose when user declined")
	}
}

func TestDoctorFixRepairsMissingCompose(t *testing.T) {
	rt := &fakeRuntime{composeErr: errors.New("compose missing")}
	app, out, _ := newTestApp(t, rt, "")

	if err := app.Run(context.Background(), []string{"doctor", "--fix", "--yes"}); err != nil {
		t.Fatalf("doctor --fix failed: %v\n%s", err, out.String())
	}
	if rt.installComposeN != 1 {
		t.Fatalf("expected doctor --fix to install compose once, got %d", rt.installComposeN)
	}
	if !strings.Contains(out.String(), "All required checks passed") {
		t.Fatalf("expected doctor success output:\n%s", out.String())
	}
}
