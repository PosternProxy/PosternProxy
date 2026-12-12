package acmeclient

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestCertID_RFC9773Format(t *testing.T) {
	aki := []byte{0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0, 0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4}
	// High-bit serial (0x80...) must retain its DER leading 0x00 sign byte.
	highBitSerial := new(big.Int).SetBytes([]byte{0x80, 0x01, 0x02, 0x03})
	leaf := &x509.Certificate{
		AuthorityKeyId: aki,
		SerialNumber:   highBitSerial,
	}
	got, err := CertID(leaf)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	want := base64.RawURLEncoding.EncodeToString(aki) + "." + base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x80, 0x01, 0x02, 0x03})
	if got != want {
		t.Fatalf("CertID = %q, want %q", got, want)
	}

	if _, err := CertID(&x509.Certificate{SerialNumber: big.NewInt(1)}); err == nil {
		t.Fatal("expected error when certificate has no AuthorityKeyId")
	}
}

func TestRenewalInfo_SelectRenewalTime(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	future := &RenewalInfo{
		WindowStart: now.Add(24 * time.Hour),
		WindowEnd:   now.Add(48 * time.Hour),
	}
	chosen := future.SelectRenewalTime(now)
	if chosen.Before(future.WindowStart) || chosen.After(future.WindowEnd) {
		t.Fatalf("chosen time %s outside [%s, %s]", chosen, future.WindowStart, future.WindowEnd)
	}

	past := &RenewalInfo{
		WindowStart: now.Add(-2 * time.Hour),
		WindowEnd:   now.Add(-time.Hour),
	}
	if got := past.SelectRenewalTime(now); !got.Equal(past.WindowStart) {
		t.Fatalf("past window selected %s, want %s", got, past.WindowStart)
	}
}

func TestInspectRateLimit(t *testing.T) {
	globalErr := fmt.Errorf("authorize order: %w", &acme.Error{
		StatusCode:  http.StatusTooManyRequests,
		ProblemType: "urn:ietf:params:acme:error:rateLimited",
		Detail:      "too many new orders recently",
		Header:      http.Header{"Retry-After": []string{"3600"}},
	})
	rl, ok := InspectRateLimit(globalErr)
	if !ok {
		t.Fatal("expected wrapped 429 error to be recognized as rate-limited")
	}
	if !rl.Global {
		t.Fatal("expected new-orders 429 to be classified as global")
	}
	if rl.RetryAfter != time.Hour {
		t.Fatalf("RetryAfter = %s, want 1h", rl.RetryAfter)
	}

	scopedErr := &acme.Error{
		StatusCode:  http.StatusTooManyRequests,
		ProblemType: "urn:ietf:params:acme:error:rateLimited",
		Detail:      "too many failed authorizations recently for app.example.com",
		Header:      http.Header{"Retry-After": []string{"1800"}},
	}
	rl2, ok := InspectRateLimit(scopedErr)
	if !ok || rl2.Global {
		t.Fatalf("expected hostname-scoped rate limit (Global=false), got %+v ok=%v", rl2, ok)
	}
	if rl2.RetryAfter != 30*time.Minute {
		t.Fatalf("RetryAfter = %s, want 30m", rl2.RetryAfter)
	}

	if _, ok := InspectRateLimit(fmt.Errorf("plain network error")); ok {
		t.Fatal("plain error should not match InspectRateLimit")
	}
}
