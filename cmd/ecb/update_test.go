package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUpdateRegisteredAndInHelp(t *testing.T) {
	var o, e bytes.Buffer
	if code := realMain([]string{"help"}, &o, &e); code != 0 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(o.String(), "update ecb to the latest release") || !strings.Contains(o.String(), "ecb update") {
		t.Fatal("help does not list update")
	}
}

func TestUpdateDevBuildRefusedNoNetwork(t *testing.T) {
	old := version
	version = "dev"
	defer func() { version = old }()
	var o, e bytes.Buffer
	if code := realMain([]string{"update", "--check"}, &o, &e); code != 1 {
		t.Fatalf("code %d, stderr %s", code, e.String())
	}
	if !strings.Contains(e.String(), "built from source") {
		t.Fatalf("stderr: %s", e.String())
	}
}

func TestUpdateRejectsArgsAndBadVersion(t *testing.T) {
	var o, e bytes.Buffer
	if code := realMain([]string{"update", "extra"}, &o, &e); code != 2 {
		t.Fatalf("args: code %d", code)
	}
	e.Reset()
	if code := realMain([]string{"update", "--version", "latest"}, &o, &e); code != 1 || !strings.Contains(e.String(), "bad --version") {
		t.Fatalf("version: code %d %s", code, e.String())
	}
}
