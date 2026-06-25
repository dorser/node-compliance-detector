package main

import (
	"testing"
	"time"
)

func TestFlagDefaults(t *testing.T) {
	cmd := newRootCommand()
	if err := cmd.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	f := cmd.Flags()
	if got, _ := f.GetString("policy"); got != "/etc/node-compliance/policy.yaml" {
		t.Errorf("policy default = %q", got)
	}
	if got, _ := f.GetBool("enrich-actor"); !got {
		t.Error("enrich-actor should default true")
	}
	if got, _ := f.GetDuration("rescan-interval"); got != 5*time.Minute {
		t.Errorf("rescan default = %s, want 5m", got)
	}
	if got, _ := f.GetDuration("debounce-max"); got != 2*time.Second {
		t.Errorf("debounce-max default = %s, want 2s", got)
	}
}

func TestFlagOverrides(t *testing.T) {
	cmd := newRootCommand()
	err := cmd.ParseFlags([]string{
		"--policy=/tmp/p.yaml",
		"--enrich-actor=false",
		"--rescan-interval=30s",
		"--log-format=text",
		"--status-file=/var/run/x",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := cmd.Flags()
	if got, _ := f.GetString("policy"); got != "/tmp/p.yaml" {
		t.Errorf("policy = %q", got)
	}
	if got, _ := f.GetBool("enrich-actor"); got {
		t.Error("enrich-actor should be false")
	}
	if got, _ := f.GetDuration("rescan-interval"); got != 30*time.Second {
		t.Errorf("rescan = %s, want 30s", got)
	}
	if got, _ := f.GetString("status-file"); got != "/var/run/x" {
		t.Errorf("status-file = %q", got)
	}
}

func TestRejectsUnknownFlagAndPositionalArgs(t *testing.T) {
	if err := newRootCommand().ParseFlags([]string{"--nope=1"}); err == nil {
		t.Error("unknown flag should error")
	}
	// cobra.NoArgs is validated during Execute before RunE, so a positional argument
	// is rejected without ever running the detector.
	cmd := newRootCommand()
	cmd.SetArgs([]string{"unexpected-positional-arg"})
	if err := cmd.Execute(); err == nil {
		t.Error("positional args should be rejected by cobra.NoArgs")
	}
}

func TestNewLogger(t *testing.T) {
	if newLogger("text") == nil || newLogger("json") == nil {
		t.Error("newLogger returned nil")
	}
}
