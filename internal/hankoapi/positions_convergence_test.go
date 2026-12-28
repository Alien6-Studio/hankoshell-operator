package hankoapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type positionServer struct {
	positions  []position
	status     int
	retryAfter string
	calls      map[string]int
}

func (s *positionServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls[r.Method]++
	if s.status != 0 {
		if s.retryAfter != "" {
			w.Header().Set("Retry-After", s.retryAfter)
		}
		w.WriteHeader(s.status)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"positions": s.positions})
	case http.MethodPatch:
		id := s.positions[0].ID
		_ = json.NewDecoder(r.Body).Decode(&s.positions[0])
		s.positions[0].ID = id
		w.WriteHeader(http.StatusNoContent)
	}
}

func convergenceFixture(t *testing.T) (*positionServer, *PositionClient, *time.Time) {
	t.Helper()
	fake := &positionServer{calls: map[string]int{}, positions: []position{
		{ID: "one", Title: "One", GroupID: "group-1", RoleIDs: []string{"B", "A"}},
		{ID: "two", Title: "Two", ParentID: "one", GroupID: "group-2"},
	}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	c, err := NewPositionClient(server.URL, "token", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	return fake, c, &now
}

func TestConvergedPositionsShareOneReadAndAreNotWritten(t *testing.T) {
	fake, c, now := convergenceFixture(t)
	one := PositionSpec{Title: "One", GroupID: "group-1", RoleIDs: []string{"A", "B", "A"}}
	two := PositionSpec{Title: "Two", ParentID: "one", GroupID: "group-2"}
	ensure := func(spec PositionSpec) {
		t.Helper()
		if _, err := c.EnsurePosition(context.Background(), "realm", spec); err != nil {
			t.Fatal(err)
		}
	}
	ensure(one)
	ensure(two)
	if fake.calls[http.MethodGet] != 1 || fake.calls[http.MethodPatch] != 0 {
		t.Fatalf("converged positions sent %v, want one read", fake.calls)
	}

	*now = now.Add(positionListWindow)
	fake.positions[0].Title = "Changed by hand"
	ensure(one)
	if fake.positions[0].Title != "One" || fake.calls[http.MethodPatch] != 1 {
		t.Fatalf("drift was not corrected once: %v %v", fake.positions[0], fake.calls)
	}

	ensure(two)
	reads := fake.calls[http.MethodGet]
	one.Title = "Renamed"
	ensure(one)
	if fake.calls[http.MethodGet] != reads+1 || fake.positions[0].Title != "Renamed" {
		t.Fatal("a write must be decided from a fresh list")
	}
}

func TestThrottlingIsBoundedAndSharedByAllPositions(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"":                              defaultRetryAfter,
		"0":                             defaultRetryAfter,
		"-5":                            defaultRetryAfter,
		"not a delay":                   defaultRetryAfter,
		"7":                             7 * time.Second,
		"9000000000000":                 maximumRetryAfter,
		"Thu, 01 Jan 2026 00:01:00 GMT": time.Minute,
	} {
		t.Run(raw, func(t *testing.T) {
			fake, c, now := convergenceFixture(t)
			fake.status, fake.retryAfter = http.StatusTooManyRequests, raw
			for _, group := range []string{"group-1", "group-2"} {
				_, err := c.EnsurePosition(context.Background(), "realm", PositionSpec{GroupID: group})
				if delay, throttled := Throttled(err); !throttled || delay != want {
					t.Fatalf("Throttled() = %s, %t, want %s", delay, throttled, want)
				}
			}
			if fake.calls[http.MethodGet] != 1 {
				t.Fatalf("sent %d requests while asked to wait", fake.calls[http.MethodGet])
			}
			*now = now.Add(want)
			fake.status = 0
			if _, err := c.EnsurePosition(context.Background(), "realm", PositionSpec{Title: "Two", ParentID: "one", GroupID: "group-2"}); err != nil {
				t.Fatalf("projection did not resume: %v", err)
			}
		})
	}
	if _, throttled := Throttled(&StatusError{Code: http.StatusBadGateway}); throttled {
		t.Fatal("a server failure is not throttling")
	}
}
