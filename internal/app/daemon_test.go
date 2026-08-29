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

func TestNextScheduledAfter(t *testing.T) {
	location := time.FixedZone("test", 8*60*60)
	now := time.Date(2026, 7, 28, 3, 30, 0, 0, location)
	next := nextScheduledAfter(now, []int{60, 240})
	want := time.Date(2026, 7, 28, 4, 0, 0, 0, location)
	if !next.Equal(want) {
		t.Fatalf("want %s, got %s", want, next)
	}

	now = time.Date(2026, 7, 28, 23, 0, 0, 0, location)
	next = nextScheduledAfter(now, []int{240})
	want = time.Date(2026, 7, 29, 4, 0, 0, 0, location)
	if !next.Equal(want) {
		t.Fatalf("want next-day %s, got %s", want, next)
	}
}

func TestScheduledRefreshRequiresVerifiedCredentialsByDefault(t *testing.T) {
	engine := &Engine{cfg: config.Runtime{File: config.File{}}}
	if engine.scheduledRefreshAllowed() {
		t.Fatal("unverified credentials unexpectedly allowed scheduled refresh")
	}
	engine.credentialsVerified = true
	if !engine.scheduledRefreshAllowed() {
		t.Fatal("verified credentials should allow scheduled refresh")
	}
	engine.credentialsVerified = false
	engine.cfg.AllowUnverifiedScheduledRefresh = true
	if !engine.scheduledRefreshAllowed() {
		t.Fatal("explicit high-risk override should allow scheduled refresh")
	}
}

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

func TestScheduledModeRecoversWhenNetworkBecomesAvailableAfterStartup(t *testing.T) {
	cfg := config.Runtime{
		File: config.File{
			Mode:      "scheduled",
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
		t.Fatal("scheduled daemon did not retry after startup network_unavailable")
	}

	checker.mu.Lock()
	calls := checker.calls
	checker.mu.Unlock()
	if calls < 2 {
		t.Fatalf("scheduled daemon performed only %d discovery call(s); want startup plus recovery probe", calls)
	}
	if engine.lastState.Code != "stopped" || engine.lastState.LastSuccessAt == "" {
		t.Fatalf("daemon never recorded a successful online recovery: %#v", engine.lastState)
	}
}
