//go:build linux

package observability

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func processOS() (rss *uint64, cpu *float64) {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil {
		seconds := float64(usage.Utime.Sec) + float64(usage.Utime.Usec)/1e6 + float64(usage.Stime.Sec) + float64(usage.Stime.Usec)/1e6
		cpu = &seconds
	}
	if raw, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 3 && fields[0] == "VmRSS:" && fields[2] == "kB" {
				if n, e := strconv.ParseUint(fields[1], 10, 64); e == nil && n <= ^uint64(0)/1024 {
					n *= 1024
					rss = &n
				}
				break
			}
		}
	}
	return
}
