package clock

import (
	"sync"
	"testing"
	"time"
)

func TestRealClock(t *testing.T) {
	c := Real{}
	before := time.Now().UTC().Add(-time.Second)
	got := c.Now()
	after := time.Now().UTC().Add(time.Second)
	if got.Location() != time.UTC {
		t.Fatalf("expected UTC location, got %v", got.Location())
	}
	if got.Before(before) || got.After(after) {
		t.Fatalf("real clock %v outside [%v, %v]", got, before, after)
	}
}

func TestFakeClock(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.FixedZone("EST", -5*3600))
	f := NewFake(t0)
	if got := f.Now(); !got.Equal(t0) || got.Location() != time.UTC {
		t.Fatalf("Now() = %v, want %v UTC", got, t0.UTC())
	}

	t1 := f.Advance(5 * time.Minute)
	if !t1.Equal(t0.Add(5 * time.Minute)) || !f.Now().Equal(t1) {
		t.Fatalf("Advance() = %v, Now() = %v", t1, f.Now())
	}

	t2 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	f.Set(t2)
	if !f.Now().Equal(t2) {
		t.Fatalf("Set() failed: got %v, want %v", f.Now(), t2)
	}

	// Concurrent safety under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			f.Advance(time.Second)
		}()
		go func() {
			defer wg.Done()
			_ = f.Now()
		}()
	}
	wg.Wait()
	if !f.Now().Equal(t2.Add(16 * time.Second)) {
		t.Fatalf("after 16 concurrent advances: got %v, want %v", f.Now(), t2.Add(16*time.Second))
	}
}
