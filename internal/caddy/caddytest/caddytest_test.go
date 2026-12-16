package caddytest

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type stubTransport func(*http.Request) (*http.Response, error)

func (s stubTransport) RoundTrip(r *http.Request) (*http.Response, error) { return s(r) }

func answer(status int) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(""))}
}

func TestRetryDropped(t *testing.T) {
	dropped := errors.New("EOF")
	for _, tc := range []struct {
		name         string
		drops        int
		status       int
		wantAttempts int
		wantErr      bool
	}{
		{"an answer is never retried, even an unwanted one", 0, 403, 1, false},
		{"a dropped request is sent again with its body", 2, 200, 3, false},
		{"it gives up", maxAttempts, 200, maxAttempts, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			client := &http.Client{Transport: RetryDropped{stubTransport(func(r *http.Request) (*http.Response, error) {
				attempts++
				if body, err := io.ReadAll(r.Body); err != nil || string(body) != "payload" {
					t.Errorf("attempt %d body = %q, %v", attempts, body, err)
				}
				if attempts <= tc.drops {
					return nil, dropped
				}
				return answer(tc.status), nil
			})}}
			resp, err := client.Post("http://caddy.test/", "text/plain", strings.NewReader("payload"))
			if attempts != tc.wantAttempts || (err != nil) != tc.wantErr {
				t.Fatalf("attempts = %d, err = %v; want %d, error %v", attempts, err, tc.wantAttempts, tc.wantErr)
			}
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}
}
