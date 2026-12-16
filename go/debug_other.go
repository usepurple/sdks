//go:build !windows

package purple

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

func nativeDebugger() bool {
	if runtime.GOOS == "darwin" {
		_, out := run("/bin/ps", "-o", "stat=", "-p", strconv.Itoa(os.Getpid()))
		return strings.Contains(out, "X")
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "TracerPid:") {
			return strings.TrimSpace(line[len("TracerPid:"):]) != "0"
		}
	}
	return false
}
