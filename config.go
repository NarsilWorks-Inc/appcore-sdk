package authclient

import "net/http"

const (
	TEMPL_MAIN_LAYOUT    string = "main"
	TEMPL_SHOW_LOGIN     string = "show_login"
	TEMPL_SWITCH_COMPANY string = "switch_company"
)

type AuthClientConfig struct {
	AuthBaseURL           string
	JWTSecret             string // Secret for JWT for building access and refresh token
	SessionMaxAge         int
	CookieDefaultMaxAge   int
	CookieSameSite        http.SameSite
	CookiePath            string
	CookieDomain          string
	SwitchCompanyFormName string // The form name if the form name is different
	OAuthApplicationID    string // Application id in Appcore
	OAuthClientID         string // Client id for the OAuth (Transaction id of the application in AppCore)
	OAuthState            string
	OAuthScope            string
	OAuthResponseType     string
	OAuthRedirectURL      string
	Templates             map[string]string
	Data                  any
}
