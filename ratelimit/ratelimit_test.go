package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// fixedClock is an injectable test clock.
type fixedClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fixedClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fixedClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestLimiter(t *testing.T, opts Options) (*Limiter, *fixedClock) {
	t.Helper()
	l, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	clock := &fixedClock{t: time.Unix(1000, 0)}
	l.now = clock.now
	return l, clock
}

func TestNewValidation(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{"zero rps", Options{RPS: 0, Burst: 1}},
		{"negative rps", Options{RPS: -1, Burst: 1}},
		{"zero burst", Options{RPS: 1, Burst: 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.opts); err == nil {
				t.Fatalf("New(%+v) succeeded, want error", tt.opts)
			}
		})
	}
}

func TestAllowBurstThenDeny(t *testing.T) {
	l, _ := newTestLimiter(t, Options{RPS: 1, Burst: 2})

	for i := range 2 {
		if ok, _ := l.Allow("subject-a"); !ok {
			t.Fatalf("request %d within burst denied", i+1)
		}
	}
	ok, retryAfter := l.Allow("subject-a")
	if ok {
		t.Fatal("request beyond burst allowed")
	}
	if retryAfter <= 0 {
		t.Fatalf("denied request reported Retry-After %v, want > 0", retryAfter)
	}
}

func TestAllowRefill(t *testing.T) {
	l, clock := newTestLimiter(t, Options{RPS: 1, Burst: 1})

	if ok, _ := l.Allow("subject-a"); !ok {
		t.Fatal("first request denied")
	}
	if ok, _ := l.Allow("subject-a"); ok {
		t.Fatal("second immediate request allowed")
	}
	clock.advance(time.Second)
	if ok, _ := l.Allow("subject-a"); !ok {
		t.Fatal("request after a full refill interval denied")
	}
}

func TestAllowPerSubjectIsolation(t *testing.T) {
	l, _ := newTestLimiter(t, Options{RPS: 1, Burst: 1})

	if ok, _ := l.Allow("subject-a"); !ok {
		t.Fatal("subject-a first request denied")
	}
	if ok, _ := l.Allow("subject-a"); ok {
		t.Fatal("subject-a second request allowed")
	}
	if ok, _ := l.Allow("subject-b"); !ok {
		t.Fatal("subject-b must have its own bucket")
	}
}

func TestAllowEmptyKeyFailsClosed(t *testing.T) {
	l, _ := newTestLimiter(t, Options{RPS: 100, Burst: 10})
	if ok, _ := l.Allow(""); ok {
		t.Fatal("empty key allowed")
	}
	if got := l.tracked(); got != 0 {
		t.Fatalf("empty key created a bucket: tracked = %d", got)
	}
}

func TestIdleBucketsEvicted(t *testing.T) {
	l, clock := newTestLimiter(t, Options{RPS: 100, Burst: 10, IdleTTL: time.Minute})

	l.Allow("subject-a")
	if got := l.tracked(); got != 1 {
		t.Fatalf("tracked = %d, want 1", got)
	}

	// Past the TTL, the next Allow sweeps the idle bucket.
	clock.advance(2 * time.Minute)
	l.Allow("subject-b")
	if got := l.tracked(); got != 1 {
		t.Fatalf("tracked = %d after sweep, want 1 (only subject-b)", got)
	}

	// A returning subject gets a fresh, full bucket.
	if ok, _ := l.Allow("subject-a"); !ok {
		t.Fatal("returning subject denied")
	}
}

func TestAllowConcurrent(t *testing.T) {
	l, _ := newTestLimiter(t, Options{RPS: 1000, Burst: 1000})
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				l.Allow("shared")
				l.Allow("other")
			}
		}()
	}
	wg.Wait()
}

// withTokenInfo simulates what auth.RequireBearerToken does: it stashes a
// verified TokenInfo on the request context. There is no exported constructor
// for the context key, so it round-trips through the real middleware.
func withTokenInfo(t *testing.T, next http.Handler, info *auth.TokenInfo) http.Handler {
	t.Helper()
	verifier := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
		return info, nil
	}
	return auth.RequireBearerToken(verifier, nil)(next)
}

func TestMiddleware(t *testing.T) {
	l, _ := newTestLimiter(t, Options{RPS: 1, Burst: 1})

	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := withTokenInfo(t, l.Middleware()(inner), &auth.TokenInfo{
		UserID:     "client-1",
		Expiration: time.Now().Add(time.Hour),
	})

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("Authorization", "Bearer test-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := do(); rec.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", rec.Code)
	}
	rec := do()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 response has no Retry-After header")
	}
}

func TestMiddlewareMissingSubjectFailsClosed(t *testing.T) {
	l, _ := newTestLimiter(t, Options{RPS: 1, Burst: 1})

	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name string
		info *auth.TokenInfo
	}{
		{"empty subject", &auth.TokenInfo{Expiration: time.Now().Add(time.Hour)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := withTokenInfo(t, l.Middleware()(inner), tt.info)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500 (fail closed)", rec.Code)
			}
		})
	}

	t.Run("no token info at all", func(t *testing.T) {
		handler := l.Middleware()(inner) // not wrapped by RequireBearerToken
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500 (fail closed)", rec.Code)
		}
	})
}
