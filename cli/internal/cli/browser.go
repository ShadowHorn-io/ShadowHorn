package cli

import (
	"os"
	"os/exec"
	"runtime"
)

// openBrowser launches url in the user's default desktop browser on a
// best-effort basis. Headless Linux sessions without DISPLAY/WAYLAND_DISPLAY
// are skipped silently.
func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return nil
		}
		return exec.Command("xdg-open", url).Start()
	}
}
