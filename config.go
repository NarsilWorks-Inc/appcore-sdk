package authclient

import "net/http"

type AuthClientConfig struct {
	AuthBaseURL    string
	ApplicationID  string
	Path           string
	CookieSameSite http.SameSite
	CookiePath     string
	CookieMaxAge   int
	CookieDomain   string
}
