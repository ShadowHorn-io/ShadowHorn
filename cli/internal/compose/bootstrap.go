package compose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const fallbackComposeVersion = "v2.32.4"

// ErrDockerPermissionDenied indicates the Docker daemon is running, but the
// current user lacks permission to access /var/run/docker.sock.
var ErrDockerPermissionDenied = errors.New("permission denied accessing Docker daemon (user is not in the 'docker' group yet)")

// ErrDockerDaemonStopped indicates Docker is installed, but its daemon is not running.
var ErrDockerDaemonStopped = errors.New("docker daemon is not running (start Docker Desktop or `sudo systemctl start docker`)")

// ComposePluginAssetName returns the official github.com/docker/compose release
// binary filename for the given GOOS/GOARCH pair.
func ComposePluginAssetName(goos, goarch string) (string, error) {
	var arch string
	switch goarch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	default:
		return "", fmt.Errorf("unsupported architecture %q for automatic Docker Compose install", goarch)
	}
	switch goos {
	case "linux", "darwin":
		return fmt.Sprintf("docker-compose-%s-%s", goos, arch), nil
	default:
		return "", fmt.Errorf("automatic Docker Compose plugin download is only supported on Linux and macOS (current OS: %s)", goos)
	}
}

// InstallComposeV2Plugin downloads the official static Docker Compose v2 CLI
// plugin into ~/.docker/cli-plugins/docker-compose without requiring sudo,
// verifying its SHA-256 digest when published by upstream.
func (c *Client) InstallComposeV2Plugin(ctx context.Context) error {
	asset, err := ComposePluginAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}
	pluginDir := filepath.Join(home, ".docker", "cli-plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", pluginDir, err)
	}
	target := filepath.Join(pluginDir, "docker-compose")

	version := latestComposeVersion(ctx)
	baseURL := fmt.Sprintf("https://github.com/docker/compose/releases/download/%s", version)
	binURL := baseURL + "/" + asset
	shaURL := binURL + ".sha256"

	fmt.Fprintf(c.Stdout, "  Downloading Docker Compose %s (%s)...\n", version, asset)
	expectedSHA := fetchExpectedSHA256(ctx, shaURL)

	tmp, err := os.CreateTemp(pluginDir, ".docker-compose-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, binURL, nil)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	req.Header.Set("User-Agent", "shadowhorn-cli")

	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("download %s: %w", binURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = tmp.Close()
		return fmt.Errorf("download %s: unexpected HTTP %d", binURL, resp.StatusCode)
	}

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hasher), resp.Body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("save docker-compose binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if expectedSHA != "" {
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if !strings.EqualFold(actualSHA, expectedSHA) {
			return fmt.Errorf("SHA-256 mismatch for %s (got %s, want %s)", asset, actualSHA, expectedSHA)
		}
	}

	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("install plugin to %s: %w", target, err)
	}
	cleanup = false

	fmt.Fprintf(c.Stdout, "  Installed Docker Compose %s to %s\n", version, target)
	return nil
}

// InstallDocker installs Docker using the host OS's native package manager.
func (c *Client) InstallDocker(ctx context.Context) error {
	switch runtime.GOOS {
	case "linux":
		return c.installDockerLinux(ctx)
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			fmt.Fprintf(c.Stdout, "  Installing Docker Desktop via Homebrew...\n")
			if err := c.stream(ctx, "", "brew", "install", "--cask", "docker"); err != nil {
				return err
			}
			fmt.Fprintf(c.Stdout, "  Docker Desktop installed. Please open Docker.app and re-run `shadowhorn`.\n")
			return nil
		}
		return errors.New("Homebrew not found; install Docker Desktop from https://docs.docker.com/desktop/install/mac-install/")
	case "windows":
		if _, err := exec.LookPath("winget"); err == nil {
			fmt.Fprintf(c.Stdout, "  Installing Docker Desktop via winget...\n")
			if err := c.stream(ctx, "", "winget", "install", "-e", "--id", "Docker.DockerDesktop"); err != nil {
				return err
			}
			fmt.Fprintf(c.Stdout, "  Docker Desktop installed. Please start Docker Desktop and re-run `shadowhorn`.\n")
			return nil
		}
		return errors.New("winget not found; install Docker Desktop from https://docs.docker.com/desktop/install/windows-install/")
	default:
		return fmt.Errorf("automatic Docker install is not supported on %s; install from https://docs.docker.com/get-docker/", runtime.GOOS)
	}
}

func (c *Client) installDockerLinux(ctx context.Context) error {
	prefix := sudoPrefix()

	switch {
	case hasCmd("apt-get"):
		fmt.Fprintf(c.Stdout, "  Installing docker.io via apt-get (may prompt for sudo password)...\n")
		if err := c.runPrivileged(ctx, prefix, "apt-get", "update"); err != nil {
			return fmt.Errorf("apt-get update: %w", err)
		}
		if err := c.runPrivileged(ctx, prefix, "apt-get", "install", "-y", "docker.io"); err != nil {
			return fmt.Errorf("apt-get install docker.io: %w", err)
		}
	case hasCmd("dnf"):
		fmt.Fprintf(c.Stdout, "  Installing docker via dnf...\n")
		if err := c.runPrivileged(ctx, prefix, "dnf", "install", "-y", "docker"); err != nil {
			return fmt.Errorf("dnf install docker: %w", err)
		}
	case hasCmd("pacman"):
		fmt.Fprintf(c.Stdout, "  Installing docker via pacman...\n")
		if err := c.runPrivileged(ctx, prefix, "pacman", "-Sy", "--noconfirm", "docker"); err != nil {
			return fmt.Errorf("pacman install docker: %w", err)
		}
	default:
		return errors.New("no supported package manager (apt-get, dnf, pacman) found; install Docker from https://docs.docker.com/get-docker/")
	}

	_ = c.StartDockerDaemon(ctx)
	_ = c.AddCurrentUserToDockerGroup(ctx)
	return nil
}

// StartDockerDaemon starts the Docker service on Linux.
func (c *Client) StartDockerDaemon(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("please start Docker Desktop manually and re-run `shadowhorn`")
	}
	prefix := sudoPrefix()
	if hasCmd("systemctl") {
		if err := c.runPrivileged(ctx, prefix, "systemctl", "enable", "--now", "docker"); err == nil {
			return nil
		}
	}
	if hasCmd("service") {
		if err := c.runPrivileged(ctx, prefix, "service", "docker", "start"); err == nil {
			return nil
		}
	}
	return errors.New("could not start docker service automatically; run `sudo systemctl start docker`")
}

// AddCurrentUserToDockerGroup adds $USER to the docker group on Linux so future
// shells can run Docker without sudo, and enables session-scoped sudo if needed.
func (c *Client) AddCurrentUserToDockerGroup(ctx context.Context) error {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		return nil
	}
	user := strings.TrimSpace(os.Getenv("USER"))
	if user == "" {
		return nil
	}
	prefix := sudoPrefix()
	if err := c.runPrivileged(ctx, prefix, "usermod", "-aG", "docker", user); err != nil {
		return err
	}
	c.EnableSudoFallback()
	fmt.Fprintf(c.Stdout, "  Added %q to the docker group (using sudo for this session; future shells won't need it).\n", user)
	return nil
}

func (c *Client) runPrivileged(ctx context.Context, prefix []string, name string, args ...string) error {
	if len(prefix) > 0 {
		all := append(append([]string(nil), prefix[1:]...), name)
		all = append(all, args...)
		return c.stream(ctx, "", prefix[0], all...)
	}
	return c.stream(ctx, "", name, args...)
}

func sudoPrefix() []string {
	if runtime.GOOS == "linux" && os.Geteuid() != 0 && hasCmd("sudo") {
		return []string{"sudo"}
	}
	return nil
}

func hasCmd(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func latestComposeVersion(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/docker/compose/releases/latest", nil)
	if err != nil {
		return fallbackComposeVersion
	}
	req.Header.Set("User-Agent", "shadowhorn-cli")
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fallbackComposeVersion
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fallbackComposeVersion
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&payload); err != nil {
		return fallbackComposeVersion
	}
	if strings.HasPrefix(payload.TagName, "v2.") || strings.HasPrefix(payload.TagName, "v5.") {
		return payload.TagName
	}
	return fallbackComposeVersion
}

func fetchExpectedSHA256(ctx context.Context, url string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "shadowhorn-cli")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(raw))
	if len(fields) > 0 && len(fields[0]) == 64 {
		return fields[0]
	}
	return ""
}
