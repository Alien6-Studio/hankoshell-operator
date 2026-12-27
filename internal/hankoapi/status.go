package hankoapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRetryAfter = 30 * time.Second
	maximumRetryAfter = 5 * time.Minute
)

// StatusError carries the status of a refused projection request. It never
// carries the response body, the endpoint or a credential.
type StatusError struct {
	Code       int
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("hanko position projection returned status %d", e.Code)
}

// Class names the family of the status, for example 4xx.
func (e *StatusError) Class() string {
	return strconv.Itoa(e.Code/100) + "xx"
}

// Throttled reports whether err is a rate limit and how long to wait. The
// delay is always positive and bounded, whatever the server announced.
func Throttled(err error) (time.Duration, bool) {
	var status *StatusError
	if !errors.As(err, &status) || status.Code != http.StatusTooManyRequests {
		return 0, false
	}
	return status.RetryAfter, true
}

func newStatusError(response *http.Response, now time.Time) *StatusError {
	status := &StatusError{Code: response.StatusCode}
	if status.Code == http.StatusTooManyRequests {
		status.RetryAfter = retryAfter(response.Header.Get("Retry-After"), now)
	}
	return status
}

func retryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	delay := defaultRetryAfter
	if seconds, err := strconv.Atoi(raw); err == nil {
		// Compare before multiplying: a huge value must not overflow.
		if seconds > int(maximumRetryAfter/time.Second) {
			return maximumRetryAfter
		}
		delay = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(raw); err == nil {
		delay = at.Sub(now)
	}
	if delay <= 0 {
		return defaultRetryAfter
	}
	return min(delay, maximumRetryAfter)
}
