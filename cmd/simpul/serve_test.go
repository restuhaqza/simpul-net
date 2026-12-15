package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestWatchReloadKeepsRunningAfterInvalidConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hup := make(chan os.Signal, 2)
	reloaded := make(chan struct{}, 2)
	go watchReload(ctx, hup, func() error {
		reloaded <- struct{}{}
		return errors.New("invalid config")
	})

	for i := 0; i < 2; i++ {
		hup <- syscall.SIGHUP
		select {
		case <-reloaded:
		case <-time.After(time.Second):
			t.Fatalf("SIGHUP %d did not reach the reload function", i+1)
		}
	}
}
