package enrich

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/arnavsharma990/bomhort-dependency-intelligence/internal/fact"
)

// Source answers one kind of question about one subject.
//
// Contract:
//   - a returned Fact has Status OK, Negative (with a Reason) or NotEvaluated
//     (with a Reason); the engine owns Source, RetrievedAt and ExpiresAt.
//   - a returned error is transient (transport, 429, 5xx, decode) and is
//     retried; it never becomes a cached answer.
//   - ErrUnsupported means "this source does not cover this subject"; the
//     engine tries the next source for that kind.
type Source interface {
	Name() string
	Kinds() []fact.Kind
	Fetch(ctx context.Context, subject string, kind fact.Kind) (fact.Fact, error)
}

// ErrUnsupported is returned by a source that does not cover a subject.
var ErrUnsupported = errors.New("unsupported subject")

// HTTPError is a transient upstream failure, carrying what the retry policy
// needs. 404 is a definite answer and must be turned into a Negative fact by
// the source, not returned as an error.
type HTTPError struct {
	Source     string
	Status     int
	RetryAfter time.Duration
	Body       string
}

func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("%s: HTTP %d", e.Source, e.Status)
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.Source, e.Status, e.Body)
}

// retryDelay is exponential backoff with full jitter, or Retry-After.
func retryDelay(attempt int, base time.Duration, err error) time.Duration {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) && httpErr.RetryAfter > 0 {
		return min(httpErr.RetryAfter, 5*time.Second)
	}
	d := base << (attempt - 1)
	half := d / 2
	return half + time.Duration(rand.Int64N(int64(half)+1))
}
