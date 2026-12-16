package authclient

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
)

// Create once and reuse globally
var client = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100, // Prevents bottlenecking on a single host
		IdleConnTimeout:     90 * time.Second,
	},
}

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
		skl = 32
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

// func unixt(unixts int64) *jwt.Time {
// 	if unixts <= 0 {
// 		return nil
// 	}
// 	return &jwt.Time{Time: time.Unix(unixts, 0).UTC()}
// }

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

func encodeURLStable(plainText string, secretKey string) (string, error) {
	sk, err := sanitizeSecretKey(secretKey)
	if err != nil {
		return "", err
	}
	data := base64.RawURLEncoding.EncodeToString([]byte(plainText))

	mac := hmac.New(sha256.New, []byte(sk))
	_, _ = mac.Write([]byte(data))

	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return data + "." + sig, nil
}

func isJwtValid(token, secretKey string, validateTimes bool) (*CustomPayload, error) {
	sk, err := sanitizeSecretKey(secretKey)
	if err != nil {
		return nil, err
	}

	// Parse JWT
	HMAC := jwt.NewHS256([]byte(sk))

	var (
		pl CustomPayload
	)

	// Validate claims "iat", "exp" and "aud".
	if validateTimes {
		now := time.Now().UTC()
		// Use jwt.ValidatePayload to build a jwt.VerifyOption.
		// Validators are run in the order informed.
		validator := jwt.ValidatePayload(
			&pl.Payload,
			jwt.IssuedAtValidator(now),
			jwt.ExpirationTimeValidator(now),
			jwt.NotBeforeValidator(now))
		_, err = jwt.Verify([]byte(token), HMAC, &pl, validator)
	} else {
		_, err = jwt.Verify([]byte(token), HMAC, &pl)
	}
	if err != nil {
		return nil, err
	}

	return &pl, nil
}

func (obj *AuthClient) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	quoted, value := clearQuotedValue(value)
	http.SetCookie(w,
		&http.Cookie{
			Name:     name,
			Value:    value,
			Quoted:   quoted,
			SameSite: obj.cookieSameSite,
			Path:     obj.cookiePath,
			MaxAge:   maxAge,
			Domain:   obj.cookieDomain,
			Secure:   obj.cookieSecure,
			HttpOnly: true,
		})
}

func parseFile(t *template.Template, templates map[string]string, name string) (*template.Template, error) {
	if customPath, ok := templates[name]; ok {
		return t.ParseFiles(customPath)
	}
	return t.ParseFS(defaultFS, "_templates/"+name+".html")
}

func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

func getApi[T any](url string, headers map[string]string) (T, error) {
	var v T

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return v, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()

	// Always drain the body so the underlying TCP connection can be reused
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return v, err
	}
	if len(body) == 0 {
		return v, errors.New("no response returned")
	}
	if err = json.Unmarshal(body, &v); err != nil {
		return v, err
	}
	return v, nil
}

func postApi[T, S any](url string, headers map[string]string, data S) (T, error) {
	var (
		payload io.Reader
		v       T
	)

	if !isNil(data) {
		b, err := json.Marshal(data)
		if err != nil {
			return v, err
		}
		payload = bytes.NewBuffer(b)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, payload)
	if err != nil {
		return v, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()

	// Always drain the body so the underlying TCP connection can be reused
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return v, err
	}
	if len(body) == 0 {
		return v, errors.New("no response returned")
	}

	// Do not proceed to JSON if the content is not JSON
	if ct := resp.Header.Get("Content-Type"); strings.ToLower(ct) != "application/json" {
		return v, nil
	}

	if err = json.Unmarshal(body, &v); err != nil {
		return v, err
	}
	return v, nil
}

func getSupportedFileExtensions() []string {
	return []string{
		// Scripts, Styles & Web Resources
		".css", ".html", ".js", ".json", ".map", ".mjs", ".wasm", ".webmanifest", ".xml",

		// Text & Documents
		".csv", ".doc", ".docx", ".odt", ".ods", ".odp", ".pdf",
		".ppt", ".pptx", ".rtf", ".txt", ".xls", ".xlsx",

		// Archives & Compressed Files
		".7z", ".bz2", ".gz", ".rar", ".tar",
		".tgz", ".xz", ".zip", ".zst",

		// Images & Icons
		".avif", ".bmp", ".gif", ".heic",
		".heif", ".ico", ".jfif", ".jpeg",
		".jpg", ".png", ".svg", ".tif",
		".tiff", ".webp",

		// Fonts
		".eot", ".otf", ".ttf", ".woff", ".woff2",

		// Audio
		".aac", ".aiff", ".flac", ".m4a", ".mid", ".midi",
		".mp3", ".oga", ".ogg", ".opus", ".wav", ".wma",

		// Video
		".avi", ".m4v", ".mkv", ".mov",
		".mp4", ".mpeg", ".mpg", ".ogv",
		".ts", ".webm", ".wmv",
	}
}
