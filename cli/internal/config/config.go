package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultUsername = "shadowhorn"
	DefaultPort     = 8080
	DefaultAPIPort  = 5000
	DefaultBind     = "127.0.0.1"
	DefaultImageTag = "latest"
	DefaultWorkers  = 2
	DefaultTimeout  = 300
)

// Config holds persistent user settings and generated credentials for a local
// ShadowHorn deployment. Stored in ~/.shadowhorn/config.json (0600).
type Config struct {
	Port            int    `json:"port"`
	APIPort         int    `json:"api_port"`
	BindAddress     string `json:"bind_address"`
	ImageTag        string `json:"image_tag"`
	Workers         int    `json:"workers"`
	Timeout         int    `json:"timeout"`
	LocalAI         bool   `json:"local_ai"`
	AutoOpenBrowser bool   `json:"auto_open_browser"`
	SourceDir       string `json:"source_dir,omitempty"`
	Username        string `json:"username"`
	InitialPassword string `json:"initial_password"`
	JWTSecret       string `json:"jwt_secret"`
}

// HomeDir returns the ShadowHorn state directory ($SHADOWHORN_HOME or ~/.shadowhorn).
func HomeDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("SHADOWHORN_HOME")); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".shadowhorn"), nil
}

// ConfigPath returns the path to config.json inside dir.
func ConfigPath(dir string) string {
	return filepath.Join(dir, "config.json")
}

// EnvPath returns the path to the generated .env file inside dir.
func EnvPath(dir string) string {
	return filepath.Join(dir, ".env")
}

// ComposePath returns the path to the managed docker-compose.yml inside dir.
func ComposePath(dir string) string {
	return filepath.Join(dir, "docker-compose.yml")
}

// Exists reports whether config.json already exists in dir.
func Exists(dir string) bool {
	_, err := os.Stat(ConfigPath(dir))
	return err == nil
}

// NewDefault creates a fresh Config with cryptographically random secrets.
func NewDefault() (*Config, error) {
	jwtSecret, err := GenerateHexSecret(32)
	if err != nil {
		return nil, fmt.Errorf("generate JWT secret: %w", err)
	}
	initPassword, err := GeneratePassword(18)
	if err != nil {
		return nil, fmt.Errorf("generate initial password: %w", err)
	}
	return &Config{
		Port:            DefaultPort,
		APIPort:         DefaultAPIPort,
		BindAddress:     DefaultBind,
		ImageTag:        DefaultImageTag,
		Workers:         DefaultWorkers,
		Timeout:         DefaultTimeout,
		LocalAI:         false,
		AutoOpenBrowser: true,
		Username:        DefaultUsername,
		InitialPassword: initPassword,
		JWTSecret:       jwtSecret,
	}, nil
}

// GenerateHexSecret returns nBytes of CSPRNG output encoded as lowercase hex.
func GenerateHexSecret(nBytes int) (string, error) {
	if nBytes < 16 {
		return "", errors.New("secret length must be at least 16 bytes")
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// GeneratePassword returns a strong CSPRNG password guaranteed to include
// uppercase, lowercase, digits, and safe symbols (no shell-quoting pitfalls).
func GeneratePassword(length int) (string, error) {
	if length < 12 {
		return "", errors.New("password length must be at least 12")
	}
	const (
		upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lower   = "abcdefghijkmnopqrstuvwxyz"
		digits  = "23456789"
		symbols = "@#%-_=+"
		all     = upper + lower + digits + symbols
	)

	pick := func(charset string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return 0, err
		}
		return charset[n.Int64()], nil
	}

	out := make([]byte, length)
	required := []string{upper, lower, digits, symbols}
	for i, set := range required {
		ch, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = ch
	}
	for i := len(required); i < length; i++ {
		ch, err := pick(all)
		if err != nil {
			return "", err
		}
		out[i] = ch
	}

	// Fisher-Yates shuffle using crypto/rand.
	for i := len(out) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(jBig.Int64())
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

// Validate checks that configuration fields are well-formed.
func (c *Config) Validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("invalid port %d (must be 1-65535)", c.Port)
	}
	if c.APIPort < 1 || c.APIPort > 65535 {
		return fmt.Errorf("invalid api_port %d (must be 1-65535)", c.APIPort)
	}
	if c.Port == c.APIPort {
		return fmt.Errorf("port and api_port cannot both be %d", c.Port)
	}
	if c.BindAddress == "" {
		return errors.New("bind_address cannot be empty")
	}
	if c.BindAddress != "localhost" && net.ParseIP(c.BindAddress) == nil {
		return fmt.Errorf("invalid bind_address %q (expected an IP such as 127.0.0.1 or 0.0.0.0)", c.BindAddress)
	}
	if strings.TrimSpace(c.ImageTag) == "" || strings.ContainsAny(c.ImageTag, " \t\r\n") {
		return fmt.Errorf("invalid image_tag %q", c.ImageTag)
	}
	if c.Workers < 1 || c.Workers > 32 {
		return fmt.Errorf("invalid workers %d (must be 1-32)", c.Workers)
	}
	if c.Timeout < 30 || c.Timeout > 3600 {
		return fmt.Errorf("invalid timeout %d (must be 30-3600 seconds)", c.Timeout)
	}
	if strings.TrimSpace(c.Username) == "" {
		return errors.New("username cannot be empty")
	}
	if len(c.InitialPassword) < 8 {
		return errors.New("initial_password must be at least 8 characters")
	}
	if len(c.JWTSecret) < 32 {
		return errors.New("jwt_secret must be at least 32 characters")
	}
	return nil
}

// UIURL returns the browser URL for accessing ShadowHorn.
func (c *Config) UIURL() string {
	host := c.BindAddress
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return fmt.Sprintf("http://%s:%d", host, c.Port)
}

// HealthURL returns the backend health check URL.
func (c *Config) HealthURL() string {
	host := c.BindAddress
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("http://%s:%d/api/health", host, c.APIPort)
}

// Load reads config.json from dir and applies sensible defaults for any missing fields.
func Load(dir string) (*Config, error) {
	raw, err := os.ReadFile(ConfigPath(dir))
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ConfigPath(dir), err)
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.APIPort == 0 {
		cfg.APIPort = DefaultAPIPort
	}
	if cfg.BindAddress == "" {
		cfg.BindAddress = DefaultBind
	}
	if cfg.ImageTag == "" {
		cfg.ImageTag = DefaultImageTag
	}
	if cfg.Workers == 0 {
		cfg.Workers = DefaultWorkers
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Username == "" {
		cfg.Username = DefaultUsername
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save writes config.json and .env atomically inside dir with restrictive permissions.
func Save(dir string, cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}

	payload, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if err := writeFileAtomic(ConfigPath(dir), payload, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(EnvPath(dir), []byte(cfg.RenderEnv()), 0o600)
}

// RenderEnv serializes the config to Docker Compose .env format.
func (c *Config) RenderEnv() string {
	var b strings.Builder
	b.WriteString("# Managed by the shadowhorn CLI. Edit via `shadowhorn config set`.\n")
	fmt.Fprintf(&b, "SHADOWHORN_PORT=%d\n", c.Port)
	fmt.Fprintf(&b, "SHADOWHORN_API_PORT=%d\n", c.APIPort)
	fmt.Fprintf(&b, "SHADOWHORN_BIND=%s\n", c.BindAddress)
	fmt.Fprintf(&b, "SHADOWHORN_IMAGE_TAG=%s\n", c.ImageTag)
	fmt.Fprintf(&b, "JWT_SECRET=%s\n", c.JWTSecret)
	fmt.Fprintf(&b, "SHADOWHORN_INIT_PASSWORD=%s\n", c.InitialPassword)
	fmt.Fprintf(&b, "GUNICORN_WORKERS=%d\n", c.Workers)
	fmt.Fprintf(&b, "GUNICORN_TIMEOUT=%d\n", c.Timeout)
	fmt.Fprintf(&b, "INSTALL_LOCAL_AI=%s\n", strconv.FormatBool(c.LocalAI))
	return b.String()
}

// Set updates a single named configuration key from a string value.
func (c *Config) Set(key, value string) error {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "port":
		v, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("port must be an integer: %w", err)
		}
		c.Port = v
	case "api_port":
		v, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("api_port must be an integer: %w", err)
		}
		c.APIPort = v
	case "bind_address", "bind":
		c.BindAddress = strings.TrimSpace(value)
	case "image_tag", "tag":
		c.ImageTag = strings.TrimSpace(value)
	case "workers":
		v, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("workers must be an integer: %w", err)
		}
		c.Workers = v
	case "timeout":
		v, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("timeout must be an integer: %w", err)
		}
		c.Timeout = v
	case "local_ai":
		v, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("local_ai must be true or false: %w", err)
		}
		c.LocalAI = v
		if v && c.Workers > 1 {
			c.Workers = 1
		}
		if v && c.Timeout < 600 {
			c.Timeout = 600
		}
	case "auto_open_browser", "open_browser":
		v, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("auto_open_browser must be true or false: %w", err)
		}
		c.AutoOpenBrowser = v
	case "source_dir":
		c.SourceDir = strings.TrimSpace(value)
	default:
		return fmt.Errorf("unknown config key %q (valid keys: port, api_port, bind_address, image_tag, workers, timeout, local_ai, auto_open_browser, source_dir)", key)
	}
	return c.Validate()
}

// DetectSourceRepo returns dir if it looks like a ShadowHorn source checkout.
func DetectSourceRepo(dir string) string {
	if dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	checks := []string{
		filepath.Join(abs, "docker-compose.yml"),
		filepath.Join(abs, "backend", "Dockerfile"),
		filepath.Join(abs, "backend", "app.py"),
		filepath.Join(abs, "package.json"),
	}
	for _, p := range checks {
		if _, err := os.Stat(p); err != nil {
			return ""
		}
	}
	return abs
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".shadowhorn-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
