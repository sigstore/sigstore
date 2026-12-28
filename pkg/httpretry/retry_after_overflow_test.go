package httpretry

import (
	"math"
	"net/http"
	"testing"
	"time"
)

func TestRetryAfterDelayOverflowSaturates(t *testing.T) {
	// 10_000_000_000s exceeds math.MaxInt64 / time.Second (~9.22e9s) and wraps
	// negative if multiplied directly as time.Duration.
	resp := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": []string{"10000000000"}},
	}
	if got := retryAfterDelay(resp); got != time.Duration(math.MaxInt64) {
		t.Fatalf("retryAfterDelay() = %v, want %v", got, time.Duration(math.MaxInt64))
	}

	// DefaultBackoff must cap overflowing Retry-After at waitMax instead of
	// falling back to jittered exponential backoff.
	const waitMax = 5 * time.Second
	if got := DefaultBackoff(10*time.Millisecond, waitMax, 0, resp); got != waitMax {
		t.Fatalf("DefaultBackoff() = %v, want waitMax %v", got, waitMax)
	}
}
