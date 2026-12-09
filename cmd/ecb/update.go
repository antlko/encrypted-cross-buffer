package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/antlko/encrypted-cross-buffer/internal/selfupdate"
)

func cmdUpdate(args []string) error {
	fs := newFlagSet("update", `Update ecb to the latest release from GitHub (github.com/antlko/encrypted-cross-buffer).
Downloads the archive for this OS/CPU, checks it against the release's SHA256SUMS and replaces
this executable. SHA256SUMS comes from the same release: it catches corrupted or wrong downloads
but is NOT a signature and does not protect against a compromised GitHub release.
A running "ecb run" keeps the old version until restarted. Config and keys are not touched.`)
	check := fs.Bool("check", false, "only report whether an update is available")
	ver := fs.String("version", "", "install this exact release tag, e.g. v1.0.0 (downgrade allowed)")
	force := fs.Bool("force", false, "let a build from source (version dev) update to the latest release")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("update takes no arguments")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	selfupdate.CleanupOld()
	return selfupdate.New(version, out).Run(ctx, selfupdate.Options{Check: *check, Version: *ver, Force: *force})
}
