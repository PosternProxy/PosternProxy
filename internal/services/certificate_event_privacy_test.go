package services

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

func TestCertificateEventDoesNotStoreProviderErrorText(t *testing.T) {
	db := testDB(t)
	svc := NewSecurityEventService(db)
	secret := "provider-credential-" + strings.Repeat("a1", 16)
	events := certificateAttemptEvents(&models.ManagedCertificate{Domain: "example.com"}, time.Now(), secevent.OutcomeFailed)
	if err := svc.Record(context.Background(), 1, events); err != nil {
		t.Fatal(err)
	}
	stored := listSecurityEvents(t, svc, SecurityEventFilter{Category: secevent.CategoryCertificate})
	if len(stored) != 1 || stored[0].Reason != "Certificate attempt failed" || strings.Contains(stored[0].Reason+stored[0].Detail, secret) {
		t.Fatalf("stored certificate events = %+v", stored)
	}
	if err := svc.Record(context.Background(), 1, []secevent.Event{{
		Category: secevent.CategoryCertificate, Outcome: secevent.OutcomeFailed,
		ObservedAt: time.Now(), Domain: "example.com", Reason: secret, Detail: secret,
	}}); err != nil {
		t.Fatal(err)
	}
	for _, event := range listSecurityEvents(t, svc, SecurityEventFilter{Category: secevent.CategoryCertificate}) {
		if event.Reason != secevent.CertificateFailureReason || event.Detail != "" {
			t.Fatalf("untrusted certificate event retained external text: %+v", event)
		}
	}
}
