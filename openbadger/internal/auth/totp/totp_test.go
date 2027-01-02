package totp

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPGenerateVerifyReplayAndSkew(t *testing.T) {
	t.Parallel()

	// RFC 6238 SHA1 secret "12345678901234567890" encoded as Base32.
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	at := time.Unix(59, 0).UTC()

	code, err := GenerateCode(secret, at)
	if err != nil {
		t.Fatalf("GenerateCode error: %v", err)
	}
	if code != "287082" {
		t.Fatalf("GenerateCode(59s) = %q, want 287082 (RFC 6238 vector)", code)
	}

	// Accept exact step
	step, ok := VerifyCode(secret, code, at, 0)
	if !ok || step != 1 {
		t.Fatalf("VerifyCode exact = (%d, %v), want (1, true)", step, ok)
	}

	// Reject replay of same step
	if _, ok := VerifyCode(secret, code, at, step); ok {
		t.Fatal("expected replayed step to be rejected")
	}

	// Accept +30s clock skew
	if _, ok := VerifyCode(secret, code, at.Add(30*time.Second), 0); !ok {
		t.Fatal("expected +30s clock skew to be accepted")
	}

	// Reject +90s skew
	if _, ok := VerifyCode(secret, code, at.Add(90*time.Second), 0); ok {
		t.Fatal("expected +90s skew to be rejected")
	}

	// Generated secret + OTPAuth URI + QR code PNG data URI
	gen, err := GenerateSecret()
	if err != nil || len(gen) != 32 {
		t.Fatalf("GenerateSecret = %q err=%v", gen, err)
	}
	formatted := FormatSecretForDisplay(gen)
	if !strings.Contains(formatted, " ") {
		t.Fatalf("FormatSecretForDisplay = %q, expected spaces", formatted)
	}
	uri := BuildOTPAuthURI("OpenBadger", "admin@example.com", gen)
	if !strings.HasPrefix(uri, "otpauth://totp/OpenBadger:admin@example.com?") || !strings.Contains(uri, "secret="+gen) {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}
	qr, err := GenerateQRDataURI(uri)
	if err != nil || !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("GenerateQRDataURI failed: err=%v prefix=%.30s", err, qr)
	}
}

func TestRecoveryCodesSingleUse(t *testing.T) {
	t.Parallel()

	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes error: %v", err)
	}
	if len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("got %d plain and %d hashes, want 8", len(plain), len(hashes))
	}

	// Match case-insensitively without hyphen
	codeNoDash := strings.ToLower(strings.ReplaceAll(plain[0], "-", ""))
	rem, ok := VerifyAndConsumeRecoveryCode(codeNoDash, hashes)
	if !ok || len(rem) != 7 {
		t.Fatalf("VerifyAndConsumeRecoveryCode = (len=%d, ok=%v), want (7, true)", len(rem), ok)
	}

	// Cannot reuse consumed code
	if _, ok := VerifyAndConsumeRecoveryCode(plain[0], rem); ok {
		t.Fatal("expected consumed recovery code to be rejected")
	}

	// Invalid code rejected
	if _, ok := VerifyAndConsumeRecoveryCode("WRONG-CODE", rem); ok {
		t.Fatal("expected invalid recovery code to be rejected")
	}
}
