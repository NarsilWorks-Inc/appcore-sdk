package authclient

import "net/http"

type AuthClientConfig struct {
	AuthBaseURL         string
	ApplicationID       string // Application id in Appcore
	ClientID            string // Client id for the OAuth (Transaction id of the application in AppCore)
	JWTSecret           string // Secret for JWT for building access and refresh token
	Path                string
	SessionMaxAge       int
	CookieDefaultMaxAge int
	CookieSameSite      http.SameSite
	CookiePath          string
	CookieDomain        string
}
