package main

import "testing"

func TestServiceCommandArgsDoesNotPassRegistryKey(t *testing.T) {
	got := serviceCommandArgs(`C:\Program Files\winssh\frpc.toml`, false)
	if len(got) != 2 {
		t.Fatalf("serviceCommandArgs() = %#v, want exactly config flag and path", got)
	}
	if got[0] != "-c" || got[1] != `C:\Program Files\winssh\frpc.toml` {
		t.Fatalf("serviceCommandArgs() = %#v, want -c and exact config path", got)
	}
	for _, arg := range got {
		if arg == "-k" || arg == "--key" {
			t.Fatalf("registry-key flag must not be passed to the service: %#v", got)
		}
	}
}

func TestServiceCommandArgsAppendsLogFlagWhenEnabled(t *testing.T) {
	got := serviceCommandArgs(`C:\Program Files\winssh\frpc.toml`, true)
	if len(got) != 3 || got[2] != "--log" {
		t.Fatalf("serviceCommandArgs(..., true) = %#v, want --log appended", got)
	}
}

func TestParseArgsLogFlag(t *testing.T) {
	if !parseArgs([]string{"--log"}).Log {
		t.Fatal("--log should set Log=true")
	}
	if !parseArgs([]string{"-L"}).Log {
		t.Fatal("-L should set Log=true")
	}
	if parseArgs(nil).Log {
		t.Fatal("Log should default to false")
	}
}

func TestParseArgsSchedulerFlags(t *testing.T) {
	p := parseArgs([]string{
		"--schedule", "--task-name", "mytask", "--task-desc", "desc here",
		"--on-start", "--at-time", "09:30", "--at-time", "18:00",
		"--retry-minutes", "5",
	})
	if !p.Schedule {
		t.Fatal("--schedule should set Schedule=true")
	}
	if p.TaskName != "mytask" || p.TaskDesc != "desc here" {
		t.Fatalf("task name/desc not parsed: %#v", p)
	}
	if !p.OnStart {
		t.Fatal("--on-start should set OnStart=true")
	}
	if len(p.AtTimes) != 2 || p.AtTimes[0] != "09:30" || p.AtTimes[1] != "18:00" {
		t.Fatalf("--at-time not accumulated: %#v", p.AtTimes)
	}
	if p.RetryMinutes != 5 {
		t.Fatalf("--retry-minutes not parsed: %#v", p)
	}
}
