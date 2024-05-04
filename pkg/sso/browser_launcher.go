package sso

import (
	"fmt"
	"go.uber.org/zap"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// TODO: wrap internal / external for BROWSER env variable or Flag
// These inputs should be coming from the UI layer
// Is there a browser_opener struct?
// TODO: to browser_accessor file
func openUrlInBrowser(url string) {
	var err error

	if env, ok := os.LookupEnv("BROWSER"); ok {
		zap.S().Debugf("using BROWSER environment variable: %s", env)
		err = exec.Command(env, url).Start()
		if err != nil {
			zap.S().Fatalf("error while opening browser: %s", err)
		}
		return
	}

	osName := determineOsName()
	switch osName {
	case "linux":
		err = exec.Command("xdg-open", url).Start()
	case "windows":
		err = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		err = exec.Command("open", url).Start()
	case "wsl":
		err = exec.Command("wslview", url).Start()
	default:
		err = fmt.Errorf("could not open %s - unsupported platform. Please open the URL manually or use the BROWSER environemnt variable to point to your browser", url)
	}
	if err != nil {
		zap.S().Error(err)
	}
}

// TODO: to browser_accessor file
func determineOsName() string {
	if isWindowsSubsystemForLinuxOS() {
		return "wsl"
	}
	return runtime.GOOS
}

// TODO: to browser_accessor file
// isWindowsSubsystemForLinuxOS determines if the program is running on WSL
// Returns true if the OS is running in WSL, false if not.
// see https://github.com/microsoft/WSL/issues/423#issuecomment-844418910
func isWindowsSubsystemForLinuxOS() bool {
	bytes, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err == nil {
		osInfo := strings.ToLower(string(bytes))
		return strings.Contains(osInfo, "wsl")
	}
	return false
}
