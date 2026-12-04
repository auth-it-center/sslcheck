package main

import (
	"crypto/tls"
	"testing"
)

func TestIsPQGroup(t *testing.T) {
	cases := map[tls.CurveID]bool{
		tls.X25519MLKEM768: true,
		tls.X25519:         false,
		tls.CurveP256:      false,
		0:                  false,
	}
	for id, want := range cases {
		if got := isPQGroup(id); got != want {
			t.Errorf("isPQGroup(%v) = %v, want %v", id, got, want)
		}
	}
}

func TestIsPQSigAlg(t *testing.T) {
	cases := map[string]bool{
		"ML-DSA-65":         true,
		"SLH-DSA-SHA2-128s": true,
		"ECDSA-SHA256":      false,
		"SHA256-RSA":        false,
		"Ed25519":           false,
		"":                  false,
	}
	for name, want := range cases {
		if got := isPQSigAlg(name); got != want {
			t.Errorf("isPQSigAlg(%q) = %v, want %v", name, got, want)
		}
	}
}
