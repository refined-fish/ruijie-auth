package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/app"
	"github.com/refined-fish/ruijie-auth/internal/config"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		writeAndReturn(app.Event{
			SchemaVersion: app.OutputSchemaVersion,
			State:         "invalid_config",
			Code:          "invalid_config",
			Message:       "a command is required: run, once, logout, discover, services, status, validate-config, or version",
			UpdatedAt:     time.Now().UTC(),
		})
		return 2
	}
	command := args[0]
	if command == "help" || command == "--help" || command == "-h" {
		if len(args) > 2 {
			return writeAndReturn(invalidCommandEvent("help received too many arguments"))
		}
		topic := ""
		if len(args) == 2 {
			topic = args[1]
		}
		return writeAndReturn(helpEvent(topic))
	}
	if command == "version" {
		if len(args) != 1 {
			return writeAndReturn(invalidCommandEvent("version does not accept arguments"))
		}
		event := app.Event{SchemaVersion: app.OutputSchemaVersion, OK: true, State: "ready", Code: "version", Message: "version information", UpdatedAt: time.Now().UTC(), Data: map[string]string{"version": version, "commit": commit, "built_at": date}}
		return writeAndReturn(event)
	}
	if !isKnownCommand(command) {
		return writeAndReturn(invalidCommandEvent(fmt.Sprintf("unknown command %q", command)))
	}
	if command == "status" {
		flags := flag.NewFlagSet("status", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		stateFile := flags.String("state-file", "ruijie-auth-state.json", "state file path")
		if err := flags.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return writeAndReturn(helpEvent("status"))
			}
			return writeAndReturn(invalidCommandEvent("status arguments are invalid: " + err.Error()))
		}
		if flags.NArg() != 0 {
			return writeAndReturn(invalidCommandEvent("status received unexpected positional arguments"))
		}
		return writeAndReturn(app.ReadStatus(*stateFile))
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "config.json", "JSON config path, or - for stdin")
	var postAuthHookFlag *string
	if command == "run" || command == "once" {
		postAuthHookFlag = flags.String("post-auth-hook", "", "optional executable invoked without shell after authentication succeeds")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return writeAndReturn(helpEvent(command))
		}
		return writeAndReturn(invalidCommandEvent(command + " arguments are invalid: " + err.Error()))
	}
	if flags.NArg() != 0 {
		return writeAndReturn(invalidCommandEvent("command received unexpected positional arguments"))
	}
	var postAuthHookPath string
	if postAuthHookFlag != nil {
		validatedHook, err := app.ValidatePostAuthHook(*postAuthHookFlag)
		if err != nil {
			return writeAndReturn(invalidCommandEvent("invalid post-auth hook: " + err.Error()))
		}
		postAuthHookPath = validatedHook
	}
	var cfg config.Runtime
	var err error
	if command == "discover" || command == "services" {
		cfg, err = config.LoadForDiscovery(*configPath)
	} else {
		// Authentication, daemon, logout and validate-config intentionally keep
		// full credential and daemon-setting validation. Logout is conservative
		// because it mutates the current session and is normally paired with a
		// configured service lifecycle.
		cfg, err = config.Load(*configPath)
	}
	if err != nil {
		event := app.Event{SchemaVersion: app.OutputSchemaVersion, State: "invalid_config", Code: "invalid_config", Message: "configuration is invalid: " + err.Error(), UpdatedAt: time.Now().UTC()}
		return writeAndReturn(event)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if command == "run" {
		engine := app.NewEngine(cfg, func(event app.Event) {
			_ = app.WriteJSON(os.Stdout, event)
		})
		engine.SetPostAuthHook(app.ExecPostAuthHook(postAuthHookPath))
		return engine.Run(ctx).ExitCode()
	}

	engine := app.NewEngine(cfg, nil)
	engine.SetPostAuthHook(app.ExecPostAuthHook(postAuthHookPath))
	var event app.Event
	switch command {
	case "once":
		event = engine.EnsureOnline(ctx)
	case "logout":
		event = engine.Logout(ctx)
	case "discover":
		event = engine.Discover(ctx)
	case "services":
		event = engine.Services(ctx)
	case "validate-config":
		event = engine.Validate()
	}
	return writeAndReturn(event)
}

func isKnownCommand(command string) bool {
	switch command {
	case "run", "once", "logout", "discover", "services", "status", "validate-config":
		return true
	default:
		return false
	}
}

func invalidCommandEvent(message string) app.Event {
	return app.Event{SchemaVersion: app.OutputSchemaVersion, State: "invalid_config", Code: "invalid_config", Message: message, UpdatedAt: time.Now().UTC()}
}

func helpEvent(topic string) app.Event {
	usage := map[string]string{
		"run":             "ruijie-auth run --config FILE [--post-auth-hook FILE]",
		"once":            "ruijie-auth once --config FILE [--post-auth-hook FILE]",
		"logout":          "ruijie-auth logout --config FILE",
		"discover":        "ruijie-auth discover --config FILE",
		"services":        "ruijie-auth services --config FILE",
		"validate-config": "ruijie-auth validate-config --config FILE",
		"status":          "ruijie-auth status --state-file FILE",
		"version":         "ruijie-auth version",
	}
	if topic != "" {
		line, ok := usage[topic]
		if !ok {
			return invalidCommandEvent(fmt.Sprintf("unknown help topic %q", topic))
		}
		return app.Event{SchemaVersion: app.OutputSchemaVersion, OK: true, State: "ready", Code: "help", Message: "command usage", UpdatedAt: time.Now().UTC(), Data: map[string]any{"command": topic, "usage": line}}
	}
	commands := []string{"run", "once", "logout", "discover", "services", "validate-config", "status", "version"}
	return app.Event{SchemaVersion: app.OutputSchemaVersion, OK: true, State: "ready", Code: "help", Message: "available commands", UpdatedAt: time.Now().UTC(), Data: map[string]any{"usage": "ruijie-auth <command> [options]", "commands": commands}}
}

func writeAndReturn(event app.Event) int {
	if err := app.WriteJSON(os.Stdout, event); err != nil {
		return 7
	}
	return event.ExitCode()
}
