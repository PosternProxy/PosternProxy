package models

import "testing"

func TestNormalizeWAF(t *testing.T) {
	mode, err := NormalizeWAF(false, "", false)
	if err != nil || mode != WAFModeDetection {
		t.Fatalf("empty mode: %q %v", mode, err)
	}
	mode, err = NormalizeWAF(true, WAFModeBlocking, false)
	if err != nil || mode != WAFModeBlocking {
		t.Fatalf("blocking: %q %v", mode, err)
	}
	if _, err := NormalizeWAF(true, "off", false); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := NormalizeWAF(true, WAFModeDetection, true); err == nil {
		t.Fatal("passthrough WAF accepted")
	}
	if _, err := NormalizeWAF(false, WAFModeBlocking, true); err != nil {
		t.Fatal(err)
	}
}
