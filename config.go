package authclient

import "net/http"

const (
	TEMPL_MAIN_LAYOUT    string = "main"
	TEMPL_SHOW_LOGIN     string = "show_login"
	TEMPL_SHOW_LOGOUT    string = "show_logout"
	TEMPL_SWITCH_COMPANY string = "switch_company"
)

type AuthClientConfig struct {
	AuthBaseUrl               string            // Authentication and authorization base URL or origin
	AuthAPIUrl                string            // Authentication API Url
	JWTSecret                 string            // Secret for JWT for building access and refresh token
	SessionMaxAge             int               // The default maximum age of a session token. The configuration setting 'auth_session_token_expiry' can modify this on the application setting
	CookieDefaultMaxAge       int               // The default maximum age of a cookie.
	CookieSameSite            http.SameSite     // Same-site configuration
	CookiePath                string            // Cookie path
	CookieDomain              string            // Cookie domain
	CookieSecure              bool              // Set secure cookie
	SwitchCompanyFormName     string            // The form name for company switching if the form name is different
	OAuthApplicationID        string            // Application id in Appcore
	OAuthClientID             string            // Client id for the OAuth (Transaction id of the application in AppCore)
	OAuthState                string            // State variable for post-authentication validation
	OAuthScope                string            // The scope of information to request
	OAuthResponseType         string            // The response type to return. The default is 'code'
	OAuthRedirectURL          string            // The URL to redirect to once authenticated
	Templates                 map[string]string // The external templates to use when the built-in templates are not appropriate. The key names to use are "main", "show_login" and "switch_company"
	Data                      any               // The data to fill the templates
	ReturnUrl                 string            // The url to return to after a successful authorization
	RefreshTokenExcludedPaths []string          // Excluded paths for RefreshToken to skip
	ShowLogs                  bool              // Show error logs in the console
}
