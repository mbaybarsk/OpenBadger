package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	DefaultIssuer     = "OpenBadger"
	DefaultPeriod     = 30
	DefaultDigits     = 6
	RecoveryCodeCount = 8

	secretByteLength = 20
	recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret generates a random 160-bit uppercase unpadded Base32 secret.
func GenerateSecret() (string, error) {
	buf := make([]byte, secretByteLength)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return strings.ToUpper(base32NoPad.EncodeToString(buf)), nil
}

// FormatSecretForDisplay groups a Base32 secret into 4-character blocks.
func FormatSecretForDisplay(secret string) string {
	cleaned := normalizeSecret(secret)
	if cleaned == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(cleaned); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(cleaned[i])
	}
	return b.String()
}

// BuildOTPAuthURI constructs an otpauth:// URI compatible with Google and Microsoft Authenticator.
func BuildOTPAuthURI(issuer, accountName, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = DefaultIssuer
	}
	accountName = strings.TrimSpace(accountName)
	if accountName == "" {
		accountName = "user"
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(accountName)
	q := url.Values{}
	q.Set("secret", normalizeSecret(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", DefaultDigits))
	q.Set("period", fmt.Sprintf("%d", DefaultPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateQRDataURI renders the otpauth URI into a self-contained PNG data URI.
func GenerateQRDataURI(otpauthURI string) (string, error) {
	pngBytes, err := qrcode.Encode(otpauthURI, qrcode.Medium, 220)
	if err != nil {
		return "", fmt.Errorf("encode qr code: %w", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes), nil
}

// GenerateCode computes the RFC 6238 6-digit TOTP code for a timestamp.
func GenerateCode(secret string, at time.Time) (string, error) {
	step := at.UTC().Unix() / DefaultPeriod
	return generateCodeForStep(secret, step)
}

func generateCodeForStep(secret string, step int64) (string, error) {
	cleaned := normalizeSecret(secret)
	if cleaned == "" {
		return "", fmt.Errorf("totp secret is required")
	}
	key, err := base32NoPad.DecodeString(cleaned)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	code := truncated % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// VerifyCode validates a 6-digit TOTP code within ±1 period (30s) and rejects replayed steps.
func VerifyCode(secret, code string, at time.Time, lastUsedStep int64) (int64, bool) {
	normalized := normalizeDigits(code)
	if len(normalized) != DefaultDigits {
		return 0, false
	}

	currentStep := at.UTC().Unix() / DefaultPeriod
	for delta := int64(-1); delta <= 1; delta++ {
		candidateStep := currentStep + delta
		if candidateStep <= lastUsedStep {
			continue
		}
		expected, err := generateCodeForStep(secret, candidateStep)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(normalized), []byte(expected)) == 1 {
			return candidateStep, true
		}
	}
	return 0, false
}

// GenerateRecoveryCodes generates count single-use recovery codes and their SHA-256 hex hashes.
func GenerateRecoveryCodes(count int) ([]string, []string, error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plain := make([]string, 0, count)
	hashes := make([]string, 0, count)

	alphabetLen := byte(len(recoveryAlphabet))
	for i := 0; i < count; i++ {
		raw := make([]byte, 8)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		chars := make([]byte, 8)
		for j, b := range raw {
			chars[j] = recoveryAlphabet[b%alphabetLen]
		}
		formatted := string(chars[:4]) + "-" + string(chars[4:])
		plain = append(plain, formatted)
		hashes = append(hashes, hashRecoveryCode(formatted))
	}
	return plain, hashes, nil
}

// VerifyAndConsumeRecoveryCode matches a recovery code against stored hashes and returns the remaining hashes.
func VerifyAndConsumeRecoveryCode(code string, hashes []string) ([]string, bool) {
	normalized := normalizeRecoveryCode(code)
	if normalized == "" || len(hashes) == 0 {
		return hashes, false
	}
	candidateHash := hashRecoveryCode(normalized)
	matchedIdx := -1
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(candidateHash), []byte(strings.ToLower(strings.TrimSpace(h)))) == 1 {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return hashes, false
	}
	remaining := make([]string, 0, len(hashes)-1)
	remaining = append(remaining, hashes[:matchedIdx]...)
	remaining = append(remaining, hashes[matchedIdx+1:]...)
	return remaining, true
}

func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func normalizeSecret(secret string) string {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	secret = strings.ReplaceAll(secret, " ", "")
	secret = strings.ReplaceAll(secret, "-", "")
	secret = strings.TrimRight(secret, "=")
	return secret
}

func normalizeDigits(code string) string {
	var b strings.Builder
	for _, r := range code {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' {
			continue
		} else {
			return ""
		}
	}
	return b.String()
}

func normalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(code)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' {
			continue
		} else {
			return ""
		}
	}
	return b.String()
}
