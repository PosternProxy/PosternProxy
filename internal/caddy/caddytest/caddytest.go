// Package caddytest supports tests that drive a real Caddy process. Only
// _test.go files may import it.
package caddytest

import (
	"net/http"
	"time"
)

const maxAttempts = 5

// RetryDropped sends a request again when its connection is dropped before an
// answer. Caddy reports a configuration as applied just before its old server
// stops, so that server can accept a connection and close it unanswered. Every
// answer is returned as it came, so a wrong status or body still fails a test.
// Use it only for requests that are safe to repeat.
type RetryDropped struct {
	// Next sends the request; nil means http.DefaultTransport.
	Next http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (r RetryDropped) RoundTrip(req *http.Request) (*http.Response, error) {
	next := r.Next
	if next == nil {
		next = http.DefaultTransport
	}
	for attempt := 1; ; attempt++ {
		resp, err := next.RoundTrip(req)
		repeatable := req.Body == nil || req.GetBody != nil
		if err == nil || attempt == maxAttempts || !repeatable || req.Context().Err() != nil {
			return resp, err
		}
		if req.GetBody != nil {
			body, bodyErr := req.GetBody()
			if bodyErr != nil {
				return nil, bodyErr
			}
			req = req.Clone(req.Context())
			req.Body = body
		}
		time.Sleep(20 * time.Millisecond)
	}
}
