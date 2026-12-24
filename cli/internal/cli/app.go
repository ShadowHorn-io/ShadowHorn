package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ShadowHorn-io/ShadowHorn/cli/internal/compose"
	"github.com/ShadowHorn-io/ShadowHorn/cli/internal/config"
)

// BuildInfo carries release metadata injected via ldflags.
type BuildInfo struct {
	Version   string
	Commit    string
	BuildDate string
}

// Runtime abstracts Docker/Compose operations so CLI behavior can be unit tested.
type Runtime interface {
	CheckDockerCLI(ctx context.Context) (string, error)
	CheckDockerDaemon(ctx context.Context) error
	CheckComposeV2(ctx context.Context) (string, error)
	InstallDocker(ctx context.Context) error
	InstallComposeV2Plugin(ctx context.Context) error
	StartDockerDaemon(ctx context.Context) error
	AddCurrentUserToDockerGroup(ctx context.Context) error
	Pull(ctx context.Context, cfg *config.Config) error
	Up(ctx context.Context, cfg *config.Config, build bool) error
	Down(ctx context.Context, cfg *config.Config, wipeVolumes bool) error
	Restart(ctx context.Context, cfg *config.Config) error
	Logs(ctx context.Context, cfg *config.Config, service string, follow bool, tail int) error
	Ps(ctx context.Context, cfg *config.Config) ([]compose.ServiceStatus, error)
	ResetPasswordInBackend(ctx context.Context, cfg *config.Config, username, newPassword string) error
}

// App is the top-level ShadowHorn CLI application.
type App struct {
	HomeDir    string
	WorkDir    string
	Build      BuildInfo
	In         io.Reader
	Out        io.Writer
	Err        io.Writer
	RT         Runtime
	HealthFunc func(ctx context.Context, url string) (*compose.HealthResponse, error)
	WaitFunc   func(ctx context.Context, url string, timeout time.Duration) (*compose.HealthResponse, error)
	OpenFunc   func(url string) error
}

// NewApp creates a production App bound to standard streams and Docker Compose.
func NewApp(build BuildInfo) (*App, error) {
	homeDir, err := config.HomeDir()
	if err != nil {
		return nil, err
	}
	wd, _ := os.Getwd()
	return &App{
		HomeDir:    homeDir,
		WorkDir:    wd,
		Build:      build,
		In:         os.Stdin,
		Out:        os.Stdout,
		Err:        os.Stderr,
		RT:         compose.NewClient(homeDir, os.Stdin, os.Stdout, os.Stderr),
		HealthFunc: compose.CheckHealth,
		WaitFunc:   compose.WaitForHealthy,
		OpenFunc:   openBrowser,
	}, nil
}

// Run dispatches a CLI invocation. Running `shadowhorn` with no arguments
// launches the smart workflow (one-time wizard on first run, otherwise start or
// display live status).
func (a *App) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.cmdSmartLaunch(ctx)
	}

	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch cmd {
	case "init", "setup":
		return a.cmdInit(ctx, rest)
	case "start", "up":
		return a.cmdStart(ctx, rest)
	case "stop", "down":
		return a.cmdStop(ctx, rest)
	case "restart":
		return a.cmdRestart(ctx, rest)
	case "status", "ps":
		return a.cmdStatus(ctx, rest)
	case "doctor":
		return a.cmdDoctor(ctx, rest)
	case "logs":
		return a.cmdLogs(ctx, rest)
	case "creds", "credentials":
		return a.cmdCreds(ctx, rest)
	case "config":
		return a.cmdConfig(ctx, rest)
	case "upgrade", "update":
		return a.cmdUpgrade(ctx, rest)
	case "reset":
		return a.cmdReset(ctx, rest)
	case "version", "-v", "--version":
		return a.cmdVersion()
	case "help", "-h", "--help":
		a.printHelp()
		return nil
	default:
		if strings.HasPrefix(cmd, "-") {
			return a.cmdStart(ctx, args)
		}
		return fmt.Errorf("unknown command %q (run `shadowhorn help` to see available commands)", cmd)
	}
}

func (a *App) cmdSmartLaunch(ctx context.Context) error {
	if !config.Exists(a.HomeDir) {
		return a.cmdInit(ctx, nil)
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		return err
	}

	if hr, err := a.HealthFunc(ctx, cfg.HealthURL()); err == nil && hr.Status == "ok" {
		a.printBanner()
		fmt.Fprintf(a.Out, "  Status   : running & healthy (database: %s)\n", hr.Database)
		fmt.Fprintf(a.Out, "  Web UI   : %s\n", cfg.UIURL())
		fmt.Fprintf(a.Out, "  API      : %s\n", cfg.HealthURL())
		fmt.Fprintf(a.Out, "  Config   : %s\n\n", a.HomeDir)
		fmt.Fprintf(a.Out, "  Tip: run `shadowhorn stop`, `shadowhorn logs -f`, or `shadowhorn creds`.\n")
		return nil
	}

	return a.startStack(ctx, cfg, false, !cfg.AutoOpenBrowser)
}

func (a *App) cmdInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	yes := fs.Bool("yes", false, "accept defaults without interactive prompts")
	fs.BoolVar(yes, "y", false, "accept defaults without interactive prompts")
	port := fs.Int("port", 0, "Web UI port (default 8080)")
	apiPort := fs.Int("api-port", 0, "Backend API port (default 5000)")
	bind := fs.String("bind", "", "Bind address (default 127.0.0.1)")
	tag := fs.String("tag", "", "Container image tag (default latest)")
	build := fs.Bool("build", false, "Build images locally from a ShadowHorn source checkout")
	sourceDir := fs.String("source", "", "Path to local ShadowHorn git repository")
	noStart := fs.Bool("no-start", false, "Write configuration without starting containers")
	noOpen := fs.Bool("no-open", false, "Do not open browser automatically")

	if err := fs.Parse(args); err != nil {
		return err
	}

	a.printBanner()
	fmt.Fprintf(a.Out, "  First-time ShadowHorn setup\n\n")

	reader := bufio.NewReader(a.In)
	if err := a.ensureDockerReadyInteractive(ctx, reader, *yes); err != nil {
		return err
	}

	var cfg *config.Config
	var err error
	if config.Exists(a.HomeDir) {
		cfg, err = config.Load(a.HomeDir)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "  Loaded existing configuration from %s\n", config.ConfigPath(a.HomeDir))
	} else {
		cfg, err = config.NewDefault()
		if err != nil {
			return err
		}
	}

	// Detect local repository checkout if requested or present in cwd.
	detectedRepo := config.DetectSourceRepo(*sourceDir)
	if detectedRepo == "" && *build {
		detectedRepo = config.DetectSourceRepo(a.WorkDir)
	}
	if detectedRepo != "" {
		cfg.SourceDir = detectedRepo
	} else if *build {
		return errors.New("--build requires running inside a ShadowHorn git repository or passing --source <path>")
	}

	if *port > 0 {
		cfg.Port = *port
	}
	if *apiPort > 0 {
		cfg.APIPort = *apiPort
	}
	if *bind != "" {
		cfg.BindAddress = *bind
	}
	if *tag != "" {
		cfg.ImageTag = *tag
	}

	if !*yes {
		if *port == 0 {
			if ans := prompt(a.Out, reader, fmt.Sprintf("  Web UI port [%d]: ", cfg.Port)); ans != "" {
				if v, err := strconv.Atoi(ans); err == nil && v >= 1 && v <= 65535 {
					cfg.Port = v
				} else {
					return fmt.Errorf("invalid port %q", ans)
				}
			}
		}
		if *bind == "" {
			if ans := prompt(a.Out, reader, fmt.Sprintf("  Bind address [%s] (use 0.0.0.0 for LAN): ", cfg.BindAddress)); ans != "" {
				cfg.BindAddress = ans
			}
		}
		if !*noOpen {
			def := "Y/n"
			if !cfg.AutoOpenBrowser {
				def = "y/N"
			}
			if ans := strings.ToLower(prompt(a.Out, reader, fmt.Sprintf("  Open browser automatically on launch? [%s]: ", def))); ans != "" {
				cfg.AutoOpenBrowser = ans == "y" || ans == "yes"
			}
		}
	}

	if err := config.Save(a.HomeDir, cfg); err != nil {
		return err
	}

	fmt.Fprintf(a.Out, "\n  Saved configuration : %s\n", config.ConfigPath(a.HomeDir))
	fmt.Fprintf(a.Out, "  Generated JWT secret & unique initial admin password.\n")

	if *noStart {
		a.printCredentialsBox(cfg, true)
		fmt.Fprintf(a.Out, "  Run `shadowhorn` whenever you are ready to launch.\n")
		return nil
	}

	if !*build && cfg.SourceDir == "" {
		fmt.Fprintf(a.Out, "\n  Pulling ShadowHorn images (tag: %s)...\n", cfg.ImageTag)
		if err := a.RT.Pull(ctx, cfg); err != nil {
			if localRepo := config.DetectSourceRepo(a.WorkDir); localRepo != "" {
				fmt.Fprintf(a.Out, "\n  Pre-built image pull failed; detected local ShadowHorn repo at %s — building locally instead...\n", localRepo)
				cfg.SourceDir = localRepo
				if saveErr := config.Save(a.HomeDir, cfg); saveErr != nil {
					return saveErr
				}
				*build = true
			} else {
				return fmt.Errorf("pull images failed: %w\nTip: if building from a git clone, run `shadowhorn init --build` inside the ShadowHorn repo", err)
			}
		}
	}

	if err := a.startStack(ctx, cfg, *build || cfg.SourceDir != "", *noOpen || !cfg.AutoOpenBrowser); err != nil {
		return err
	}

	a.printCredentialsBox(cfg, true)
	return nil
}

func (a *App) cmdStart(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	noOpen := fs.Bool("no-open", false, "do not open browser automatically")
	build := fs.Bool("build", false, "rebuild local images before starting")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	if err := a.ensureDockerReady(ctx); err != nil {
		return err
	}
	if *build && cfg.SourceDir == "" {
		if repo := config.DetectSourceRepo(a.WorkDir); repo != "" {
			cfg.SourceDir = repo
			_ = config.Save(a.HomeDir, cfg)
		} else {
			return errors.New("--build requires running inside a ShadowHorn repo or setting `shadowhorn config set source_dir <path>`")
		}
	}
	return a.startStack(ctx, cfg, *build, *noOpen || !cfg.AutoOpenBrowser)
}

func (a *App) startStack(ctx context.Context, cfg *config.Config, build bool, noOpen bool) error {
	a.printBanner()
	fmt.Fprintf(a.Out, "  Starting ShadowHorn services...\n")
	if err := a.RT.Up(ctx, cfg, build); err != nil {
		return fmt.Errorf("start stack: %w", err)
	}

	fmt.Fprintf(a.Out, "  Waiting for backend health check (%s)...\n", cfg.HealthURL())
	hr, err := a.WaitFunc(ctx, cfg.HealthURL(), 90*time.Second)
	if err != nil {
		fmt.Fprintf(a.Err, "  Warning: backend did not become healthy yet (%v).\n  Inspect logs with `shadowhorn logs backend`.\n", err)
		return err
	}

	fmt.Fprintf(a.Out, "\n  ShadowHorn is ready! (database: %s)\n", hr.Database)
	fmt.Fprintf(a.Out, "  Web UI : %s\n", cfg.UIURL())
	fmt.Fprintf(a.Out, "  API    : %s\n\n", cfg.HealthURL())

	if !noOpen && a.OpenFunc != nil {
		_ = a.OpenFunc(cfg.UIURL())
	}
	return nil
}

func (a *App) cmdStop(ctx context.Context, args []string) error {
	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	if err := a.ensureDockerReady(ctx); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Stopping ShadowHorn services (data volumes preserved)...\n")
	if err := a.RT.Down(ctx, cfg, false); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "ShadowHorn stopped. Run `shadowhorn` to start again.\n")
	return nil
}

func (a *App) cmdRestart(ctx context.Context, args []string) error {
	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	if err := a.ensureDockerReady(ctx); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Restarting ShadowHorn services...\n")
	if err := a.RT.Restart(ctx, cfg); err != nil {
		return err
	}
	hr, err := a.WaitFunc(ctx, cfg.HealthURL(), 60*time.Second)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "ShadowHorn restarted & healthy (database: %s) -> %s\n", hr.Database, cfg.UIURL())
	return nil
}

func (a *App) cmdStatus(ctx context.Context, _ []string) error {
	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	a.printBanner()
	fmt.Fprintf(a.Out, "  Config : %s\n", config.ConfigPath(a.HomeDir))
	fmt.Fprintf(a.Out, "  Web UI : %s\n", cfg.UIURL())
	if cfg.SourceDir != "" {
		fmt.Fprintf(a.Out, "  Mode   : local source (%s)\n", cfg.SourceDir)
	} else {
		fmt.Fprintf(a.Out, "  Mode   : pre-built images (tag: %s)\n", cfg.ImageTag)
	}

	if hr, err := a.HealthFunc(ctx, cfg.HealthURL()); err == nil {
		fmt.Fprintf(a.Out, "  Health : OK (database: %s)\n\n", hr.Database)
	} else {
		fmt.Fprintf(a.Out, "  Health : UNREACHABLE (%v)\n\n", err)
	}

	services, err := a.RT.Ps(ctx, cfg)
	if err != nil {
		return fmt.Errorf("query container status: %w", err)
	}
	if len(services) == 0 {
		fmt.Fprintf(a.Out, "  No ShadowHorn containers found. Run `shadowhorn` to launch.\n")
		return nil
	}

	fmt.Fprintf(a.Out, "  %-12s %-12s %-12s %s\n", "SERVICE", "STATE", "HEALTH", "STATUS")
	fmt.Fprintf(a.Out, "  %s\n", strings.Repeat("-", 62))
	for _, s := range services {
		health := s.Health
		if health == "" {
			health = "-"
		}
		fmt.Fprintf(a.Out, "  %-12s %-12s %-12s %s\n", s.Service, s.State, health, s.Status)
	}
	return nil
}

func (a *App) cmdDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	fix := fs.Bool("fix", false, "automatically install/start missing Docker or Docker Compose dependencies")
	yes := fs.Bool("yes", false, "accept auto-fix prompts without asking")
	fs.BoolVar(yes, "y", false, "accept auto-fix prompts without asking")
	if err := fs.Parse(args); err != nil {
		return err
	}

	a.printBanner()
	if *fix {
		fmt.Fprintf(a.Out, "  Checking and repairing ShadowHorn prerequisites...\n\n")
		reader := bufio.NewReader(a.In)
		if err := a.ensureDockerReadyInteractive(ctx, reader, *yes); err != nil {
			return err
		}
		fmt.Fprintln(a.Out)
	}

	fmt.Fprintf(a.Out, "  Running ShadowHorn diagnostics...\n\n")

	failures := 0
	ok := func(label, detail string) {
		fmt.Fprintf(a.Out, "  [OK]   %-22s %s\n", label, detail)
	}
	warn := func(label, detail string) {
		fmt.Fprintf(a.Out, "  [WARN] %-22s %s\n", label, detail)
	}
	fail := func(label, detail string) {
		failures++
		fmt.Fprintf(a.Out, "  [FAIL] %-22s %s\n", label, detail)
	}

	if ver, err := a.RT.CheckDockerCLI(ctx); err != nil {
		fail("Docker CLI", err.Error())
	} else {
		ok("Docker CLI", ver)
	}

	if err := a.RT.CheckDockerDaemon(ctx); err != nil {
		fail("Docker Daemon", err.Error())
	} else {
		ok("Docker Daemon", "running and reachable")
	}

	if ver, err := a.RT.CheckComposeV2(ctx); err != nil {
		fail("Docker Compose v2", err.Error())
	} else {
		ok("Docker Compose v2", "v"+strings.TrimPrefix(ver, "v"))
	}

	if !config.Exists(a.HomeDir) {
		warn("Configuration", fmt.Sprintf("not initialized yet (%s) — run `shadowhorn`", a.HomeDir))
	} else if cfg, err := config.Load(a.HomeDir); err != nil {
		fail("Configuration", err.Error())
	} else {
		ok("Configuration", config.ConfigPath(a.HomeDir))

		if hr, err := a.HealthFunc(ctx, cfg.HealthURL()); err == nil {
			ok("Backend Health", fmt.Sprintf("200 OK (database: %s)", hr.Database))
		} else {
			if portInUse(cfg.BindAddress, cfg.Port) {
				warn("Web UI Port", fmt.Sprintf("port %d is in use, but backend health failed (%v)", cfg.Port, err))
			} else {
				warn("Backend Health", "stack is not running (run `shadowhorn` to start)")
			}
		}
	}

	fmt.Fprintln(a.Out)
	if failures > 0 {
		return fmt.Errorf("doctor found %d issue(s) to fix (tip: run `shadowhorn doctor --fix` to auto-repair Docker/Compose)", failures)
	}
	fmt.Fprintf(a.Out, "  All required checks passed.\n")
	return nil
}

func (a *App) cmdLogs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	follow := fs.Bool("f", false, "follow log output")
	fs.BoolVar(follow, "follow", false, "follow log output")
	tail := fs.Int("tail", 100, "number of lines to show from the end")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	service := ""
	if fs.NArg() > 0 {
		service = fs.Arg(0)
	}
	return a.RT.Logs(ctx, cfg, service, *follow, *tail)
}

func (a *App) cmdCreds(ctx context.Context, args []string) error {
	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}

	if len(args) > 0 && strings.EqualFold(args[0], "reset") {
		fs := flag.NewFlagSet("creds reset", flag.ContinueOnError)
		fs.SetOutput(a.Err)
		customPw := fs.String("password", "", "new password (leave empty to auto-generate a strong random password)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		newPw := strings.TrimSpace(*customPw)
		if newPw == "" {
			newPw, err = config.GeneratePassword(18)
			if err != nil {
				return err
			}
		} else if len(newPw) < 8 {
			return errors.New("password must be at least 8 characters")
		}

		if err := a.RT.ResetPasswordInBackend(ctx, cfg, cfg.Username, newPw); err != nil {
			return err
		}
		cfg.InitialPassword = newPw
		if err := config.Save(a.HomeDir, cfg); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Admin password reset successfully (password change will be prompted on next login).\n")
		a.printCredentialsBox(cfg, true)
		return nil
	}

	fs := flag.NewFlagSet("creds", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	reveal := fs.Bool("reveal", false, "print the initial password in plain text")
	if err := fs.Parse(args); err != nil {
		return err
	}

	a.printCredentialsBox(cfg, *reveal)
	if !*reveal {
		fmt.Fprintf(a.Out, "  Run `shadowhorn creds --reveal` to display the initial password, or `shadowhorn creds reset` to generate a new one.\n")
	}
	return nil
}

func (a *App) cmdConfig(_ context.Context, args []string) error {
	if len(args) > 0 && strings.EqualFold(args[0], "path") {
		fmt.Fprintln(a.Out, config.ConfigPath(a.HomeDir))
		return nil
	}

	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}

	if len(args) == 0 || strings.EqualFold(args[0], "show") {
		fmt.Fprintf(a.Out, "Config file       : %s\n", config.ConfigPath(a.HomeDir))
		fmt.Fprintf(a.Out, "port              : %d\n", cfg.Port)
		fmt.Fprintf(a.Out, "api_port          : %d\n", cfg.APIPort)
		fmt.Fprintf(a.Out, "bind_address      : %s\n", cfg.BindAddress)
		fmt.Fprintf(a.Out, "image_tag         : %s\n", cfg.ImageTag)
		fmt.Fprintf(a.Out, "workers           : %d\n", cfg.Workers)
		fmt.Fprintf(a.Out, "timeout           : %d\n", cfg.Timeout)
		fmt.Fprintf(a.Out, "local_ai          : %t\n", cfg.LocalAI)
		fmt.Fprintf(a.Out, "auto_open_browser : %t\n", cfg.AutoOpenBrowser)
		if cfg.SourceDir != "" {
			fmt.Fprintf(a.Out, "source_dir        : %s\n", cfg.SourceDir)
		}
		return nil
	}

	if strings.EqualFold(args[0], "set") {
		if len(args) != 3 {
			return errors.New("usage: shadowhorn config set <key> <value>")
		}
		if err := cfg.Set(args[1], args[2]); err != nil {
			return err
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Updated %s = %s. Run `shadowhorn restart` (or `shadowhorn start`) to apply.\n", args[1], args[2])
		return nil
	}

	return fmt.Errorf("unknown config subcommand %q (expected: show, set, path)", args[0])
}

func (a *App) cmdUpgrade(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	tag := fs.String("tag", "", "upgrade to a specific image tag (e.g. v1.1.0)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	if err := a.ensureDockerReady(ctx); err != nil {
		return err
	}

	if *tag != "" {
		if err := cfg.Set("image_tag", *tag); err != nil {
			return err
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			return err
		}
	}

	if cfg.SourceDir != "" {
		fmt.Fprintf(a.Out, "Rebuilding ShadowHorn from local source (%s)...\n", cfg.SourceDir)
		return a.startStack(ctx, cfg, true, true)
	}

	fmt.Fprintf(a.Out, "Pulling latest ShadowHorn images (tag: %s)...\n", cfg.ImageTag)
	if err := a.RT.Pull(ctx, cfg); err != nil {
		return err
	}
	return a.startStack(ctx, cfg, false, true)
}

func (a *App) cmdReset(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	yes := fs.Bool("yes", false, "skip confirmation prompt")
	fs.BoolVar(yes, "y", false, "skip confirmation prompt")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := a.loadOrHintInit()
	if err != nil {
		return err
	}
	if !*yes {
		reader := bufio.NewReader(a.In)
		ans := prompt(a.Out, reader, "This will stop ShadowHorn and DELETE all MongoDB & OSINT data volumes. Type 'reset' to confirm: ")
		if ans != "reset" {
			fmt.Fprintf(a.Out, "Reset cancelled.\n")
			return nil
		}
	}

	if err := a.ensureDockerReady(ctx); err != nil {
		return err
	}
	if err := a.RT.Down(ctx, cfg, true); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "ShadowHorn stack stopped and volumes removed. Run `shadowhorn` for a clean start.\n")
	return nil
}

func (a *App) cmdVersion() error {
	fmt.Fprintf(a.Out, "shadowhorn %s (commit: %s, built: %s, %s/%s)\n",
		a.Build.Version, a.Build.Commit, a.Build.BuildDate, runtime.GOOS, runtime.GOARCH)
	return nil
}

func (a *App) ensureDockerReady(ctx context.Context) error {
	if _, err := a.RT.CheckDockerCLI(ctx); err != nil {
		return err
	}
	if err := a.RT.CheckDockerDaemon(ctx); err != nil {
		return err
	}
	if _, err := a.RT.CheckComposeV2(ctx); err != nil {
		return err
	}
	return nil
}

// ensureDockerReadyInteractive checks Docker CLI, daemon/socket access, and
// Docker Compose, offering one-key automatic installation/repair when missing.
func (a *App) ensureDockerReadyInteractive(ctx context.Context, reader *bufio.Reader, autoYes bool) error {
	confirm := func(question string) bool {
		if autoYes {
			return true
		}
		ans := strings.ToLower(prompt(a.Out, reader, question))
		return ans == "" || ans == "y" || ans == "yes"
	}

	// 1. Docker CLI
	if _, err := a.RT.CheckDockerCLI(ctx); err != nil {
		fmt.Fprintf(a.Out, "  Docker was not found on this machine.\n")
		if !confirm("  Install Docker automatically now? [Y/n]: ") {
			return err
		}
		if instErr := a.RT.InstallDocker(ctx); instErr != nil {
			return fmt.Errorf("automatic Docker install failed: %w", instErr)
		}
		if _, err := a.RT.CheckDockerCLI(ctx); err != nil {
			return err
		}
	}

	// 2. Docker Daemon & socket permissions
	if err := a.RT.CheckDockerDaemon(ctx); err != nil {
		if errors.Is(err, compose.ErrDockerPermissionDenied) {
			fmt.Fprintf(a.Out, "  Permission denied accessing the Docker socket.\n")
			if !confirm("  Add your user to the 'docker' group and continue via sudo for this session? [Y/n]: ") {
				return err
			}
			if grpErr := a.RT.AddCurrentUserToDockerGroup(ctx); grpErr != nil {
				return fmt.Errorf("configure docker group: %w", grpErr)
			}
		} else {
			fmt.Fprintf(a.Out, "  Docker daemon is not running.\n")
			if !confirm("  Start the Docker service automatically now? [Y/n]: ") {
				return err
			}
			if startErr := a.RT.StartDockerDaemon(ctx); startErr != nil {
				return fmt.Errorf("start Docker daemon: %w", startErr)
			}
		}
		if err := a.RT.CheckDockerDaemon(ctx); err != nil {
			// On Linux, after starting daemon, the user may still lack socket group access.
			if errors.Is(err, compose.ErrDockerPermissionDenied) {
				if confirm("  Docker started, but your user needs 'docker' group access. Configure now? [Y/n]: ") {
					if grpErr := a.RT.AddCurrentUserToDockerGroup(ctx); grpErr != nil {
						return fmt.Errorf("configure docker group: %w", grpErr)
					}
					if err := a.RT.CheckDockerDaemon(ctx); err != nil {
						return err
					}
				} else {
					return err
				}
			} else {
				return err
			}
		}
	}

	// 3. Docker Compose v2 plugin (or standalone docker-compose)
	if _, err := a.RT.CheckComposeV2(ctx); err != nil {
		fmt.Fprintf(a.Out, "  Docker Compose v2 plugin is not installed.\n")
		if !confirm("  Download Docker Compose v2 to ~/.docker/cli-plugins/docker-compose (no sudo required)? [Y/n]: ") {
			return err
		}
		if instErr := a.RT.InstallComposeV2Plugin(ctx); instErr != nil {
			return fmt.Errorf("automatic Docker Compose install failed: %w", instErr)
		}
		if _, err := a.RT.CheckComposeV2(ctx); err != nil {
			return err
		}
	}

	return nil
}

func (a *App) loadOrHintInit() (*config.Config, error) {
	if !config.Exists(a.HomeDir) {
		return nil, fmt.Errorf("ShadowHorn is not initialized yet (%s not found). Run `shadowhorn` to set it up", config.ConfigPath(a.HomeDir))
	}
	return config.Load(a.HomeDir)
}

func (a *App) printBanner() {
	fmt.Fprintf(a.Out, "\n  ShadowHorn CLI %s — OSINT & Threat Intelligence Platform\n", a.Build.Version)
	fmt.Fprintf(a.Out, "  %s\n", strings.Repeat("─", 58))
}

func (a *App) printCredentialsBox(cfg *config.Config, reveal bool) {
	pw := "**************** (hidden; pass --reveal)"
	if reveal {
		pw = cfg.InitialPassword
	}
	fmt.Fprintf(a.Out, "\n  ┌─ ShadowHorn Login Credentials ──────────────────────────\n")
	fmt.Fprintf(a.Out, "  │ URL      : %s\n", cfg.UIURL())
	fmt.Fprintf(a.Out, "  │ Username : %s\n", cfg.Username)
	fmt.Fprintf(a.Out, "  │ Password : %s\n", pw)
	fmt.Fprintf(a.Out, "  │ Note     : You will be prompted to change this password on first login.\n")
	fmt.Fprintf(a.Out, "  └─────────────────────────────────────────────────────────\n\n")
}

func (a *App) printHelp() {
	fmt.Fprintf(a.Out, `ShadowHorn CLI %s — One-command setup & lifecycle manager for ShadowHorn

Usage:
  shadowhorn                     First-time setup wizard, or start & open ShadowHorn
  shadowhorn <command> [flags]

Commands:
  init       Run the setup wizard (--yes, --port, --bind, --build, --source)
  start      Start ShadowHorn and wait for health (--no-open, --build)
  stop       Stop all services (keeps all MongoDB & OSINT data)
  restart    Restart all services
  status     Show live container status, health check, and URLs
  doctor     Diagnose Docker, Compose, ports, config, and health (--fix to auto-repair)
  logs       View service logs (usage: shadowhorn logs [backend|frontend|mongo] [-f])
  creds      Show login URL/credentials (--reveal) or reset password (creds reset)
  config     Show or update config (config show | config set <key> <val> | config path)
  upgrade    Pull latest ShadowHorn images and restart safely (--tag vX.Y.Z)
  reset      Stop services and wipe all database/OSINT volumes (--yes)
  version    Show CLI version info
  help       Show this help message

Examples:
  shadowhorn                     # One-time setup on first run, instant launch thereafter
  shadowhorn init --yes          # Unattended setup with defaults
  shadowhorn init --build        # Build from a local git clone of ShadowHorn
  shadowhorn config set port 9090
  shadowhorn creds reset
  shadowhorn doctor
`, a.Build.Version)
}

func prompt(out io.Writer, r *bufio.Reader, label string) string {
	fmt.Fprint(out, label)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func portInUse(bind string, port int) bool {
	host := bind
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
