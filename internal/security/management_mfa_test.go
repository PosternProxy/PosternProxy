package security

import (
	"encoding/base32"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestManagementTOTPRFCVectors(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, tc := range []struct {
		unix int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			step, err := ValidateTOTP(secret, tc.code, time.Unix(tc.unix, 0), 0)
			if err != nil || step != tc.unix/30 {
				t.Fatalf("accepted step = %d, error = %v; want %d", step, err, tc.unix/30)
			}
		})
	}
}

func TestManagementTOTPWindowAndReplay(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, tc := range []struct {
		name     string
		unix     int64
		lastStep int64
		wantOK   bool
	}{
		{"previous step", 89, 0, true},
		{"current step", 59, 0, true},
		{"next step", 29, 0, true},
		{"too old", 119, 0, false},
		{"replayed", 59, 1, false},
		{"older than last accepted", 59, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			step, err := ValidateTOTP(secret, "287082", time.Unix(tc.unix, 0), tc.lastStep)
			if (err == nil) != tc.wantOK {
				t.Fatalf("step = %d, error = %v; success = %v", step, err, tc.wantOK)
			}
			if tc.wantOK && step != 1 {
				t.Fatalf("step = %d, want code's step 1", step)
			}
		})
	}
	if _, err := ValidateTOTP(secret, "081804", time.Unix(1111111049, 0), 0); err == nil {
		t.Error("accepted a code two steps ahead")
	}
}

func TestManagementTOTPRejectsMalformedInput(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, code := range []string{"", "28708", "0287082", "28708x", " 287082", "287082 ", "２８７０８２"} {
		if _, err := ValidateTOTP(secret, code, time.Unix(59, 0), 0); err == nil {
			t.Errorf("accepted malformed code %q", code)
		}
	}
	if _, err := ValidateTOTP("invalid secret!", "287082", time.Unix(59, 0), 0); err == nil {
		t.Error("accepted invalid secret")
	}
}

func TestManagementTOTPEnrollmentMaterial(t *testing.T) {
	seen := make(map[string]bool)
	for range 10 {
		secret, uri, err := NewTOTP("operator@example.com")
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
		if err != nil || len(decoded) != 20 {
			t.Fatalf("secret is not 20 bytes: length %d, error %v", len(decoded), err)
		}
		if seen[secret] {
			t.Fatal("enrollment reused a secret")
		}
		seen[secret] = true
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		if u.Scheme != "otpauth" || u.Host != "totp" || !strings.Contains(u.Path, "operator@example.com") {
			t.Fatalf("unexpected enrollment URI %q", uri)
		}
		if u.Query().Get("secret") != secret || u.Query().Get("issuer") == "" {
			t.Fatal("enrollment URI lacks matching secret or issuer")
		}
	}
}

func TestManagementRecoveryCodeGeneration(t *testing.T) {
	format := regexp.MustCompile(`^[A-Za-z2-9]{5}-[A-Za-z2-9]{5}$`)
	seen := make(map[string]bool)
	for range 10 {
		codes, err := NewRecoveryCodes()
		if err != nil {
			t.Fatal(err)
		}
		if len(codes) != 10 {
			t.Fatalf("got %d recovery codes, want 10", len(codes))
		}
		for _, code := range codes {
			if !format.MatchString(code) {
				t.Fatalf("unexpected recovery code format %q", code)
			}
			hash := RecoveryCodeHash(code)
			if seen[hash] {
				t.Fatal("generated a duplicate recovery code")
			}
			seen[hash] = true
			if !RecoveryCodeMatches(hash, code) {
				t.Fatal("generated code does not match its hash")
			}
		}
	}
}

func TestManagementRecoveryCodeNormalization(t *testing.T) {
	hash := RecoveryCodeHash("abcde-fghjk")
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(hash) {
		t.Fatal("recovery code is not stored as a SHA-256 hex digest")
	}
	for _, code := range []string{"abcde-fghjk", "abcdefghjk", "ABCDE-FGHJK", "ABCDEFGHJK"} {
		if !RecoveryCodeMatches(hash, code) || RecoveryCodeHash(code) != hash {
			t.Errorf("normalized form %q did not match", code)
		}
	}
	for _, code := range []string{"", "abcde-fghjm", "abcdefghj", "abcdefghjkk"} {
		if RecoveryCodeMatches(hash, code) {
			t.Errorf("incorrect recovery code %q matched", code)
		}
	}
	for _, malformedHash := range []string{"", "invalid", strings.Repeat("0", 64)} {
		if RecoveryCodeMatches(malformedHash, "abcde-fghjk") {
			t.Error("incorrect hash matched recovery code")
		}
	}
}
