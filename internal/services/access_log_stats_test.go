package services

import (
	"context"
	"testing"

	"github.com/posternproxy/posternproxy/internal/accesslog"
)

func TestAccessLogViewShowsRefusedRequests(t *testing.T) {
	f := newAccessLogFixture(t)
	f.proxyHost(t, 1, `["example.com"]`, true)
	for range accesslog.MaxOutstanding {
		if !f.svc.acquire(1) {
			t.Fatal("request refused before the limit")
		}
		defer f.svc.release(1)
	}
	view, err := f.svc.ServerView(context.Background(), 1, accesslog.Request{})
	if err != nil || view.State != AccessLogStateBusy || view.LogQueueStats.RequestsRefused != 1 {
		t.Fatalf("saturated view = %+v, error = %v", view, err)
	}
}
