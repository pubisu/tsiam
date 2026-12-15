// Command tsiam issues JWTs to the nodes of a Tailscale tailnet, for workload identity federation.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := newRootCommand().ExecuteContext(ctx)
	stop()
	if err != nil {
		_, printErr := fmt.Fprintln(os.Stderr, "Error:", err)
		if printErr != nil {
			// stderr is gone, so the exit code is the only way left to report the failure
			os.Exit(2)
		}
		os.Exit(1)
	}
}
