package compose

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShadowHorn-io/ShadowHorn/cli/internal/config"
)

//go:embed assets/docker-compose.prod.yml
var prodComposeYAML []byte

const ProjectName = "shadowhorn"

// ServiceStatus describes one container managed by Docker Compose.
type ServiceStatus struct {
	Name    string `json:"Name"`
	Service string `json:"Service"`
	State   string `json:"State"`
	Health  string `json:"Health"`
	Status  string `json:"Status"`
}

// HealthResponse mirrors ShadowHorn's /api/health payload.
type HealthResponse struct {
	Status   string `json:"status"`
	Database string `json:"database"`
}

// Client wraps Docker and Docker Compose v2 operations for ShadowHorn.
type Client struct {
	HomeDir string
	Stdout  io.Writer
	Stderr  io.Writer
	Stdin   io.Reader
}

// NewClient constructs a Compose client rooted at homeDir.
func NewClient(homeDir string, in io.Reader, out, errOut io.Writer) *Client {
	return &Client{
		HomeDir: homeDir,
		Stdin:   in,
		Stdout:  out,
		Stderr:  errOut,
	}
}

// EnsureComposeFile writes the embedded production docker-compose.yml into HomeDir.
func (c *Client) EnsureComposeFile() (string, error) {
	if err := os.MkdirAll(c.HomeDir, 0o700); err != nil {
		return "", err
	}
	target := config.ComposePath(c.HomeDir)
	if err := os.WriteFile(target, prodComposeYAML, 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", target, err)
	}
	return target, nil
}

// CheckDockerCLI verifies the docker binary is installed.
func (c *Client) CheckDockerCLI(ctx context.Context) (string, error) {
	out, err := c.capture(ctx, "", "docker", "--version")
	if err != nil {
		return "", errors.New("docker is not installed or not in PATH (install from https://docs.docker.com/get-docker/)")
	}
	return strings.TrimSpace(out), nil
}

// CheckDockerDaemon verifies the Docker engine is running and reachable.
func (c *Client) CheckDockerDaemon(ctx context.Context) error {
	if _, err := c.capture(ctx, "", "docker", "info", "--format", "{{.ServerVersion}}"); err != nil {
		return errors.New("docker daemon is not running (start Docker Desktop or `sudo systemctl start docker`)")
	}
	return nil
}

// CheckComposeV2 verifies `docker compose` (v2 plugin) is available.
func (c *Client) CheckComposeV2(ctx context.Context) (string, error) {
	out, err := c.capture(ctx, "", "docker", "compose", "version", "--short")
	if err != nil {
		return "", errors.New("docker compose v2 is not available (install Docker Compose plugin v2+)")
	}
	return strings.TrimSpace(out), nil
}

// baseArgs returns the common `docker compose` arguments for either pre-built
// GHCR mode or local source-repo build mode.
func (c *Client) baseArgs(cfg *config.Config, useSource bool) ([]string, string, error) {
	envFile := c.dockerPath(config.EnvPath(c.HomeDir))
	if useSource && cfg.SourceDir != "" {
		composeFile := filepath.Join(cfg.SourceDir, "docker-compose.yml")
		if _, err := os.Stat(composeFile); err != nil {
			return nil, "", fmt.Errorf("source compose file not found at %s: %w", composeFile, err)
		}
		return []string{"compose", "-p", ProjectName, "-f", c.dockerPath(composeFile), "--env-file", envFile}, cfg.SourceDir, nil
	}

	composeFile, err := c.EnsureComposeFile()
	if err != nil {
		return nil, "", err
	}
	return []string{"compose", "-p", ProjectName, "-f", c.dockerPath(composeFile), "--env-file", envFile}, c.HomeDir, nil
}

// dockerPath translates Linux paths to Windows paths when running inside WSL
// against a Windows Docker Desktop binary (e.g. /mnt/c/.../docker or docker.exe).
// On native Linux, macOS, and Windows it returns p unchanged.
func (c *Client) dockerPath(p string) string {
	if os.Getenv("WSL_DISTRO_NAME") == "" {
		return p
	}
	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		return p
	}
	lower := strings.ToLower(dockerBin)
	if !strings.HasSuffix(lower, ".exe") && !strings.HasPrefix(lower, "/mnt/") {
		return p
	}
	if _, err := exec.LookPath("wslpath"); err != nil {
		return p
	}
	out, err := exec.Command("wslpath", "-w", p).Output()
	if err != nil {
		return p
	}
	if win := strings.TrimSpace(string(out)); win != "" {
		return win
	}
	return p
}

// Pull fetches the latest pre-built images.
func (c *Client) Pull(ctx context.Context, cfg *config.Config) error {
	args, workDir, err := c.baseArgs(cfg, false)
	if err != nil {
		return err
	}
	args = append(args, "pull")
	return c.stream(ctx, workDir, "docker", args...)
}

// Up starts the ShadowHorn stack in detached mode.
func (c *Client) Up(ctx context.Context, cfg *config.Config, build bool) error {
	useSource := build && cfg.SourceDir != ""
	args, workDir, err := c.baseArgs(cfg, useSource)
	if err != nil {
		return err
	}
	args = append(args, "up", "-d")
	if useSource {
		args = append(args, "--build")
	}
	return c.stream(ctx, workDir, "docker", args...)
}

// Down stops the ShadowHorn stack. When wipeVolumes is true, MongoDB and OSINT
// volumes are also removed.
func (c *Client) Down(ctx context.Context, cfg *config.Config, wipeVolumes bool) error {
	useSource := cfg.SourceDir != ""
	args, workDir, err := c.baseArgs(cfg, useSource)
	if err != nil {
		return err
	}
	args = append(args, "down", "--remove-orphans")
	if wipeVolumes {
		args = append(args, "-v")
	}
	return c.stream(ctx, workDir, "docker", args...)
}

// Restart restarts all services in the stack.
func (c *Client) Restart(ctx context.Context, cfg *config.Config) error {
	useSource := cfg.SourceDir != ""
	args, workDir, err := c.baseArgs(cfg, useSource)
	if err != nil {
		return err
	}
	args = append(args, "restart")
	return c.stream(ctx, workDir, "docker", args...)
}

// Logs streams or prints logs for all services or one specific service.
func (c *Client) Logs(ctx context.Context, cfg *config.Config, service string, follow bool, tail int) error {
	useSource := cfg.SourceDir != ""
	args, workDir, err := c.baseArgs(cfg, useSource)
	if err != nil {
		return err
	}
	args = append(args, "logs", fmt.Sprintf("--tail=%d", tail))
	if follow {
		args = append(args, "-f")
	}
	if service != "" {
		args = append(args, service)
	}
	return c.stream(ctx, workDir, "docker", args...)
}

// Ps returns the live container status list for the ShadowHorn compose project.
func (c *Client) Ps(ctx context.Context, cfg *config.Config) ([]ServiceStatus, error) {
	useSource := cfg.SourceDir != ""
	args, workDir, err := c.baseArgs(cfg, useSource)
	if err != nil {
		return nil, err
	}
	args = append(args, "ps", "--all", "--format", "json")
	raw, err := c.capture(ctx, workDir, "docker", args...)
	if err != nil {
		if detail := strings.TrimSpace(raw); detail != "" {
			return nil, fmt.Errorf("%w: %s", err, detail)
		}
		return nil, err
	}
	return ParsePsJSON(raw)
}

// ParsePsJSON parses both Docker Compose v2 NDJSON and JSON-array `ps --format json` outputs.
func ParsePsJSON(raw string) ([]ServiceStatus, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []ServiceStatus
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, fmt.Errorf("parse compose ps array: %w", err)
		}
		return list, nil
	}
	var list []ServiceStatus
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item ServiceStatus
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return nil, fmt.Errorf("parse compose ps line: %w", err)
		}
		list = append(list, item)
	}
	return list, nil
}

// ResetPasswordInBackend safely updates the user's password inside the running
// backend container using environment variables (never interpolating secrets into code).
func (c *Client) ResetPasswordInBackend(ctx context.Context, cfg *config.Config, username, newPassword string) error {
	useSource := cfg.SourceDir != ""
	args, workDir, err := c.baseArgs(cfg, useSource)
	if err != nil {
		return err
	}
	args = append(args,
		"exec", "-T",
		"-e", "SH_RESET_USER="+username,
		"-e", "SH_RESET_PASS="+newPassword,
		"backend",
		"python", "-c",
		"import os, auth; auth.reset_user_password(os.environ['SH_RESET_USER'], os.environ['SH_RESET_PASS'], must_change=True)",
	)
	if out, err := c.capture(ctx, workDir, "docker", args...); err != nil {
		if strings.TrimSpace(out) != "" {
			return fmt.Errorf("reset password in backend: %w (%s)", err, strings.TrimSpace(out))
		}
		return fmt.Errorf("reset password in backend: %w (is ShadowHorn running? run `shadowhorn start` first)", err)
	}
	return nil
}

// CheckHealth probes ShadowHorn's /api/health endpoint once.
func CheckHealth(ctx context.Context, healthURL string) (*HealthResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected health HTTP status %d", resp.StatusCode)
	}
	var hr HealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&hr); err != nil {
		return nil, fmt.Errorf("decode health response: %w", err)
	}
	if hr.Status != "ok" {
		return &hr, fmt.Errorf("unhealthy status %q (database: %s)", hr.Status, hr.Database)
	}
	return &hr, nil
}

// WaitForHealthy polls healthURL until healthy or timeout expires.
func WaitForHealthy(ctx context.Context, healthURL string, timeout time.Duration) (*HealthResponse, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		hr, err := CheckHealth(ctx, healthURL)
		if err == nil {
			return hr, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("timed out waiting for %s: %w", healthURL, lastErr)
	}
	return nil, fmt.Errorf("timed out waiting for %s", healthURL)
}

func (c *Client) stream(ctx context.Context, workDir, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Stdout = c.Stdout
	cmd.Stderr = c.Stderr
	cmd.Stdin = c.Stdin
	return cmd.Run()
}

func (c *Client) capture(ctx context.Context, workDir, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}
