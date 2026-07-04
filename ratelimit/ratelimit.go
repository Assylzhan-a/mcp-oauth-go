// Package ratelimit provides a per-subject token-bucket rate limiter for
// OAuth-protected MCP routes.
//
// The limiter keys buckets by the authenticated token subject, so it must run
// inside the bearer-token gate (after auth.RequireBearerToken), where the
// verified [auth.TokenInfo] is available on the request context. Keying by the
// verified subject rather than by IP or header means a client cannot dodge the
// limit by changing addresses, and two clients never share a bucket.
//
// A request with no verified subject fails closed with 500: reaching the
// limiter unauthenticated is server miswiring, and falling back to a shared
// anonymous bucket would let one caller starve everyone else.
//
// The limiter is in-process. Behind N replicas the effective rate is N times
// the configured rate; a precise global quota needs a shared store, which is
// out of scope here.
package ratelimit

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// defaultIdleTTL is how long an unused bucket survives before eviction.
const defaultIdleTTL = 3 * time.Minute

// Options configures a [Limiter].
type Options struct {
	// RPS is the sustained request rate allowed per subject. Required, > 0.
	RPS float64
	// Burst is the bucket capacity: how many requests a subject may issue at
	// once before the sustained rate applies. Required, >= 1.
	Burst int
	// IdleTTL bounds memory: a subject's bucket is evicted after this long
	// without a request, and a returning subject gets a fresh, full bucket.
	// Defaults to three minutes.
	IdleTTL time.Duration
}

// Limiter rate-limits requests with one token bucket per subject.
type Limiter struct {
	rps     float64
	burst   float64
	idleTTL time.Duration

	// now is the clock, injectable for deterministic tests. It drives both
	// bucket refill and idle eviction.
	now func() time.Time

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

// bucket tracks one subject's remaining tokens.
type bucket struct {
	tokens   float64
	refilled time.Time
	lastSeen time.Time
}

// New validates opts and returns a Limiter.
func New(opts Options) (*Limiter, error) {
	if opts.RPS <= 0 {
		return nil, fmt.Errorf("ratelimit: RPS must be > 0, got %v", opts.RPS)
	}
	if opts.Burst < 1 {
		return nil, fmt.Errorf("ratelimit: Burst must be >= 1, got %d", opts.Burst)
	}
	ttl := opts.IdleTTL
	if ttl <= 0 {
		ttl = defaultIdleTTL
	}
	return &Limiter{
		rps:     opts.RPS,
		burst:   float64(opts.Burst),
		idleTTL: ttl,
		now:     time.Now,
		buckets: make(map[string]*bucket),
	}, nil
}

// Allow reports whether a request for key may proceed. When denied it returns
// how long the caller should wait before retrying, suitable for a Retry-After
// header. An empty key is always denied and creates no bucket: the caller must
// resolve the subject before rate limiting, never share a bucket.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if key == "" {
		return false, 0
	}

	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweep(now)

	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, refilled: now}
		l.buckets[key] = b
	}
	b.lastSeen = now

	// Refill for the time elapsed since the last refill, capped at capacity.
	elapsed := now.Sub(b.refilled).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rps)
		b.refilled = now
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	// Time until the bucket holds one full token again.
	wait := time.Duration((1 - b.tokens) / l.rps * float64(time.Second))
	return false, wait
}

// maybeSweep evicts idle buckets at most once per IdleTTL. Sweeping inside
// Allow keeps memory bounded without a background goroutine to manage. The
// caller must hold l.mu.
func (l *Limiter) maybeSweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.idleTTL {
		return
	}
	l.lastSweep = now
	for key, b := range l.buckets {
		if now.Sub(b.lastSeen) > l.idleTTL {
			delete(l.buckets, key)
		}
	}
}

// tracked returns the number of live buckets. Used by tests.
func (l *Limiter) tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Middleware returns HTTP middleware that applies the limiter per token
// subject. It must be installed inside auth.RequireBearerToken, which puts the
// verified TokenInfo on the request context. A missing subject is a server
// wiring error and fails closed with 500; a throttled request gets 429 with a
// Retry-After header of at least one second.
func (l *Limiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := auth.TokenInfoFromContext(r.Context())
			if info == nil || info.UserID == "" {
				http.Error(w, "rate limiter found no token subject; is it installed inside RequireBearerToken?", http.StatusInternalServerError)
				return
			}

			allowed, retryAfter := l.Allow(info.UserID)
			if !allowed {
				seconds := int(math.Ceil(retryAfter.Seconds()))
				if seconds < 1 {
					seconds = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(seconds))
				http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
