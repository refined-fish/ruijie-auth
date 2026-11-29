package app

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/config"
	"github.com/refined-fish/ruijie-auth/internal/discovery"
)

func TestFutureAfterUsesCurrentClock(t *testing.T) {
	current := time.Date(2026, 7, 29, 0, 30, 5, 0, time.Local)
	engine := &Engine{now: func() time.Time { return current }}
	if got, want := engine.futureAfter(2*time.Second), current.Add(2*time.Second); !got.Equal(want) {
		t.Fatalf("want %s, got %s", want, got)
	}
}

func TestWithJitterStaysWithinBounds(t *testing.T) {
	base := 10 * time.Second
	for i := 0; i < 100; i++ {
		actual := withJitter(base)
		if actual < 8*time.Second || actual > 12*time.Second {
			t.Fatalf("jitter out of bounds: %s", actual)
		}
	}
}

func TestNextBackoffCapsAtRetryLimit(t *testing.T) {
	if got := nextBackoff(time.Minute, 3*time.Minute); got != 2*time.Minute {
		t.Fatalf("want 2m, got %s", got)
	}
	if got := nextBackoff(2*time.Minute, 3*time.Minute); got != 3*time.Minute {
		t.Fatalf("want 3m cap, got %s", got)
	}
}

func TestServerRejectionClassification(t *testing.T) {
	for _, code := range []string{
		"credentials_rejected",
		"service_rejected",
		"captcha_required",
		"already_online",
		"login_failed",
		"unsupported_password_characters",
		"unsupported_password_length",
	} {
		if !isServerRejection(code) {
			t.Fatalf("expected %q to be classified as server rejection", code)
		}
	}
	for _, code := range []string{
		"portal_unreachable",
		"portal_unsupported",
		"login_request_failed",
		"verification_failed",
		"network_unavailable",
		"restricted_network",
	} {
		if isServerRejection(code) {
			t.Fatalf("did not expect %q to be classified as server rejection", code)
		}
	}
}

type sequenceDiscovery struct {
	mu       sync.Mutex
	outcomes []discovery.Outcome
	calls    int
}

func (s *sequenceDiscovery) Check(context.Context) discovery.Outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := s.calls
	s.calls++
	if index >= len(s.outcomes) {
		index = len(s.outcomes) - 1
	}
	return s.outcomes[index]
}

func TestGuardDaemonRecoversWhenNetworkBecomesAvailableAfterStartup(t *testing.T) {
	cfg := config.Runtime{
		File: config.File{
			StateFile: filepath.Join(t.TempDir(), "state.json"),
		},
		ProbeEvery: 2 * time.Millisecond,
	}
	checker := &sequenceDiscovery{outcomes: []discovery.Outcome{
		{Status: discovery.NetworkUnavailable},
		{Status: discovery.Online, OnlineMatches: 1, Responses: 1},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var online sync.Once
	engine := &Engine{
		cfg:       cfg,
		discovery: checker,
		now:       time.Now,
		sink: func(event Event) {
			if event.Code == "online" {
				online.Do(cancel)
			}
		},
	}

	result := make(chan Event, 1)
	go func() { result <- engine.Run(ctx) }()
	select {
	case event := <-result:
		if event.Code != "stopped" {
			t.Fatalf("unexpected daemon result: %#v", event)
		}
	case <-time.After(time.Second):
		cancel()
		t.Fatal("daemon did not retry after startup network_unavailable")
	}

	checker.mu.Lock()
	calls := checker.calls
	checker.mu.Unlock()
	if calls < 2 {
		t.Fatalf("daemon performed only %d discovery call(s); want startup plus recovery probe", calls)
	}
	if engine.lastState.Code != "stopped" || engine.lastState.LastSuccessAt == "" {
		t.Fatalf("daemon never recorded a successful online recovery: %#v", engine.lastState)
	}
}
