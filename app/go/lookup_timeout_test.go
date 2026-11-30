package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A key lookup gives up at the cache's deadline, LOOKUP_TIMEOUT_SECONDS,
// with the database still silent.
func TestLookupGivesUpAtItsDeadline(t *testing.T) {
	// A database that answers only when the query's context ends, as the
	// drivers do.
	silent := func(ctx context.Context, _ string) (row, bool, error) {
		select {
		case <-ctx.Done():
			return row{}, false, ctx.Err()
		case <-time.After(30 * time.Second):
			return row{}, false, nil
		}
	}
	c := newKeyCache(silent, plainKeys{}, 10, time.Minute, time.Minute, 100*time.Millisecond)
	start := time.Now()
	_, _, err := c.lookupBounded("example.com")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the deadline", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("gave up after %s, the deadline is 100ms", d)
	}
}

// LOOKUP_TIMEOUT_SECONDS reaches the config; 0 or a word stops the start.
func TestLookupTimeoutFromTheEnvironment(t *testing.T) {
	t.Setenv("DB_DSN", "x")
	t.Setenv("KEY_DECRYPT", "none")
	t.Setenv("LOOKUP_TIMEOUT_SECONDS", "3")
	if c, err := loadConfig(); err != nil || c.lookupTimeout != 3*time.Second {
		t.Errorf("%s %v, want 3s", c.lookupTimeout, err)
	}
	for _, v := range []string{"0", "-1", "ten"} {
		t.Setenv("LOOKUP_TIMEOUT_SECONDS", v)
		if _, err := loadConfig(); err == nil {
			t.Errorf("LOOKUP_TIMEOUT_SECONDS %q accepted", v)
		}
	}
}
