package authclient

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
)

func clearQuotedValue(value string) (bool, string) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) == 1 {
		return false, value
	}
	fidx := value[0:1]
	lidx := value[len(value)-1:]
	quoted := fidx == `"` && lidx == `"`
	if quoted {
		value = strings.ReplaceAll(value, `"`, "")
	}
	return quoted, value
}

func sanitizeSecretKey(sk string) (string, error) {
	sk = strings.TrimSpace(sk)
	skl := len(sk)
	if skl == 0 {
		return "", fmt.Errorf("secret key not set")
	}
	if skl < 32 {
		sk += strings.Repeat("1", 32-skl)
	}
	if skl == 32 {
		return sk, nil
	}
	decoders :=
		[]*base64.Encoding{
			base64.RawURLEncoding, // Most common for 43-char JWT secrets
			base64.URLEncoding,    // URL-safe with padding
			base64.RawStdEncoding, // Standard without padding
			base64.StdEncoding,    // Standard with padding
		}

	for _, decoder := range decoders {
		if decoded, err := decoder.DecodeString(sk); err == nil {
			// A valid base-encoded secret MUST yield exactly 32 bytes (256 bits)
			if len(decoded) == 32 {
				return string(decoded), nil
			}
		}
	}

	return sk, fmt.Errorf("secret is neither a valid base-encoded 32-byte key nor a 32-character plain string")
}

func unixt(unixts int64) *jwt.Time {
	if unixts <= 0 {
		return nil
	}
	return &jwt.Time{Time: time.Unix(unixts, 0).UTC()}
}

func jwtNowAdjust(secs int) *jwt.Time {
	untm := time.Now().UTC().Add(time.Duration(secs) * time.Second)
	return &jwt.Time{Time: untm}
}

func getCookieValue(r *http.Request, name string) (string, bool) {
	ck, err := r.Cookie(name)
	if err != nil {
		return "", false
	}
	return ck.Value, true
}

func encodeVerification(plainVfy string, secretKey string) (string, error) {
	sk, err := sanitizeSecretKey(secretKey)
	if err != nil {
		return "", err
	}
	c, err := aes.NewCipher([]byte(sk))
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(c)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	vfb := gcm.Seal(nonce, nonce, []byte(plainVfy), nil)
	vfbs := base64.RawStdEncoding.EncodeToString(vfb)
	return vfbs, nil
}
