package authclient

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NarsilWorks-Inc/appcore/api/dto"
	auth "github.com/NarsilWorks-Inc/appcore/api/dto"
	ub "github.com/eaglebush/urlbuilder"
	"github.com/gbrlsnchs/jwt/v3"
	"github.com/go-chi/chi/v5"
	"github.com/segmentio/ksuid"
	rsl "github.com/stdutil/result"
	"github.com/stdutil/std"
)

//go:embed _templates/*.html
var defaultFS embed.FS

type (
	AuthClient struct {
		// AuthClient core fields
		authBaseUrl           string
		returnUrl             string
		routePath             string
		switchCompanyFormName string
		templates             map[string]string

		// Application fields
		applicationId string
		clientId      string
		jwtSecret     string

		// Cookie fields
		cookieSameSite      http.SameSite
		cookiePath          string
		cookieDomain        string
		cookieDefaultMaxAge int
		sessionMaxAge       int

		// OAuth fields
		responseType string
		scope        string
		redirectUrl  string

		// Internal
		_refreshTokenExcludedPaths []string
		_refreshTokenExcludedExts  []string

		// Template variables
		Data any
	}

	CustomPayload struct {
		jwt.Payload
		UserName      string
		Domain        string
		ApplicationID string
		DeviceID      string
		TenantID      string
		Verification  string
	}

	// OAuthTokenResult represents authorization provider's response for token request
	OAuthTokenResult struct {
		TokenType             string `json:"token_type,omitempty"`
		AccessToken           string `json:"access_token,omitempty"`
		AccessTokenExpiresIn  int    `json:"access_token_expires_in,omitempty"`
		RefreshToken          string `json:"refresh_token,omitempty"`
		RefreshTokenExpiresIn int    `json:"refresh_token_expires_in,omitempty"`
		Scope                 string `json:"scope,omitempty"`
	}

	OAuthData struct {
		Type           *string           `json:"type,omitempty"`
		ApplicationID  *string           `json:"application_id,omitempty"`
		Domains        *string           `json:"domains,omitempty"`
		State          *string           `json:"state,omitempty"`
		Code           *string           `json:"code,omitempty"`
		RedirectURL    *string           `json:"redirect_url,omitempty"`
		RequireCompany bool              `json:"require_company"`
		UserInfo       *auth.UserAccount `json:"user_info,omitempty"`
		SessionExpiry  int               `json:"session_expiry,omitempty"`
		RefreshExpiry  int               `json:"refresh_expiry,omitempty"`
	}
)

// New creates a new AuthClient
func New(cfg AuthClientConfig) (*AuthClient, error) {
	css := cfg.CookieSameSite
	if css == 0 {
		css = http.SameSiteDefaultMode
	}
	cp := cfg.CookiePath
	if cp == "" {
		cp = "/"
	}
	dma := cfg.CookieDefaultMaxAge
	if dma == 0 {
		dma = 1296000 // 15 days
	}
	sma := cfg.SessionMaxAge
	if sma == 0 {
		sma = 600 // 10 minutes
	}
	jsk := cfg.JWTSecret
	if jsk == "" {
		return nil, errors.New("invalid secret")
	}
	scfn := cfg.SwitchCompanyFormName
	if scfn == "" {
		scfn = "company"
	}
	scope := cfg.OAuthScope
	if scope == "" {
		scope = "user.name user.ideal user.display user.email"
	}
	respType := cfg.OAuthResponseType
	if respType == "" {
		respType = "code"
	}

	// Add file extensions to filter

	fileExts := []string{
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
	abu, err := url.Parse(cfg.AuthBaseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid auth base url: %s", err.Error())
	}

	return &AuthClient{
		authBaseUrl:                fmt.Sprintf("%s://%s", abu.Scheme, abu.Host),
		applicationId:              cfg.OAuthApplicationID,
		clientId:                   cfg.OAuthClientID,
		jwtSecret:                  jsk,
		cookieSameSite:             css,
		cookiePath:                 cp,
		cookieDefaultMaxAge:        dma,
		cookieDomain:               cfg.CookieDomain,
		sessionMaxAge:              sma,
		templates:                  cfg.Templates,
		switchCompanyFormName:      scfn,
		scope:                      scope,
		responseType:               respType,
		redirectUrl:                cfg.OAuthRedirectURL,
		Data:                       cfg.Data,
		returnUrl:                  cfg.ReturnUrl,
		_refreshTokenExcludedPaths: cfg.RefreshTokenExcludedPaths,
		_refreshTokenExcludedExts:  fileExts,
	}, nil
}

// RegisterRoutes registers the routes that handle requests
//
// Parameters:
//
//   - r: chi.Router
//   - path: desired path to as a prefix to routes
func (obj *AuthClient) RegisterRoutes(r chi.Router, path string) error {
	if obj.applicationId == "" {
		return fmt.Errorf("application id not set")
	}

	// Sanitize path
	path = strings.TrimSpace(path)
	if path != "" && path != "/" {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		path = strings.TrimSuffix(path, "/")
	}

	obj.routePath = path

	r.Get(path+"/login", obj.showLogin)
	r.Post(path+"/result", obj.loginResultHandler)

	r.Get(path+"/switch", obj.showSwitchCompany)
	r.Post(path+"/switch", obj.switchHandler)

	obj._refreshTokenExcludedPaths =
		append(obj._refreshTokenExcludedPaths,
			[]string{
				path + "/login",
				path + "/result",
				path + "/switch",
			}...)
	return nil
}

// GetPermissions retrieve the permissions of the authenticated user in an application
//
// Returns a map with the ff structure: map[<module id>][]{"CanAdd","CanEdit","CanDelete"}
func (obj *AuthClient) GetPermissions(r *http.Request) (map[string][]string, error) {
	permMap := make(map[string][]string)

	appId := obj.applicationId
	domain, _ := getCookieValue(r, appId+"-appdomain")
	sessionId, _ := getCookieValue(r, appId+"-sessionid")

	aup, err := getApi[rsl.ResultAny[[]auth.UserPermission]](
		ub.NewUrl(
			obj.authBaseUrl,
			ub.Path(dto.PathUserPermission),
			ub.Path("modperm"),
			ub.Query("domid", domain),
			ub.Query("appid", appId),
			ub.EndPathWithSlash(true),
		).Build(),
		map[string]string{
			"Authorization": "Bearer " + sessionId,
		},
	)
	if err != nil {
		return permMap, nil
	}
	if !aup.OK() {
		return permMap, nil
	}

	// Group permissions here
	for _, p := range aup.Data {
		if p.ModuleID == nil || p.PermissionID == nil {
			continue
		}
		modID := *p.ModuleID
		permMap[modID] = append(permMap[modID], *p.PermissionID)
	}

	return permMap, nil
}

// RefreshToken checks for the current session and renews the session if not found in the cookies.
//
// A successful refresh will update the user session.
//
// To bypass additional file extensions from entering this middleware, add a file extension in the
// RefreshTokenExcludedPaths option.
func (obj *AuthClient) RefreshToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}

		urlPath := r.URL.Path

		// Filter files being retrieved from the path
		ext := strings.ToLower(path.Ext(r.URL.Path))
		if slices.Contains(obj._refreshTokenExcludedExts, ext) {
			next.ServeHTTP(w, r)
			return
		}

		if std.In(urlPath, obj._refreshTokenExcludedPaths...) {
			next.ServeHTTP(w, r)
			return
		}

		u, err := url.Parse(obj.authBaseUrl)
		if err != nil || u.Scheme == "" || u.Host == "" {
			http.Error(w, fmt.Sprintf("invalid auth base url: %s", err.Error()), http.StatusInternalServerError)
			return
		}

		appId := obj.applicationId

		// If the session is there, proceed to the next handler
		accTkn, exists := getCookieValue(r, appId+"-sessionid")

		if exists && accTkn != "" &&
			func() bool {
				_, err := isJwtValid(accTkn, obj.jwtSecret, true)
				if err != nil {
					return false
				}
				return true
			}() {
			next.ServeHTTP(w, r)
			return
		}

		// If the refresh token isn't there, redirect to login
		refTkn, exists := getCookieValue(r, appId+"-refresh")
		if !exists || refTkn == "" {
			http.Redirect(w, r, obj.routePath+"/login", http.StatusFound)
			return
		}

		domain, _ := getCookieValue(r, appId+"-appdomain")

		rs, err := postApi[rsl.ResultAny[*OAuthTokenResult], any](
			ub.NewUrl(
				obj.authBaseUrl,
				ub.Query("mode", "refresh-token"),
				ub.Query("domain", domain),
				ub.EndPathWithSlash(true),
			).Build(),
			map[string]string{
				"Authorization": "Bearer " + refTkn,
			}, nil,
		)
		if !rs.OK() || rs.Data == nil {
			fmt.Printf("Error on RefreshToken: %s", rs.MessagesToString())

			// Invalidate cookies
			obj.setCookie(w, appId+"-login", "", -1)
			obj.setCookie(w, appId+"-appdomain", "", -1)

			// Standard token result
			obj.setCookie(w, appId+"-sessionid", "", -1)
			obj.setCookie(w, appId+"-refresh", "", -1)

			// Show login but refresh page
			http.Redirect(w, r, obj.routePath+"/login", http.StatusFound)
			return
		}
		ors := rs.Data

		if ors.AccessToken == "" || ors.AccessTokenExpiresIn < 0 {
			http.Redirect(w, r, obj.routePath+"/login", http.StatusFound)
			return
		}

		// Write only the session id
		obj.setCookie(w, appId+"-sessionid", ors.AccessToken, ors.AccessTokenExpiresIn)

		// Instead of serving the url requested, we redirect to it
		// because the session needs to be retrieved from the browser
		http.Redirect(w, r, r.RequestURI, http.StatusTemporaryRedirect)
	})
}

// showLogin renders the page w
func (obj *AuthClient) showLogin(w http.ResponseWriter, r *http.Request) {
	if obj.applicationId == "" {
		http.Error(w, "application id is not set", http.StatusInternalServerError)
		return
	}

	if obj.clientId == "" {
		http.Error(w, "client id is not set", http.StatusInternalServerError)
		return
	}

	_, err := url.Parse(obj.authBaseUrl)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid auth base url: %s", err.Error()), http.StatusInternalServerError)
		return
	}

	state, _ := encodeURLStable(fmt.Sprintf("%s-%s-%d", obj.applicationId, obj.clientId, time.Now().UTC().UnixNano()), obj.jwtSecret)
	obj.setCookie(w, obj.applicationId+"-state", state, obj.cookieDefaultMaxAge)

	parent, err := parseFile(template.New("root"), obj.templates, TEMPL_MAIN_LAYOUT)
	if err != nil {
		http.Error(w, fmt.Sprintf("template embedded parsing error: %s", err.Error()), http.StatusInternalServerError)
		return
	}

	// Insert a function to get the user domains array
	childFuncs := template.FuncMap{
		"ApplicationID": func() any { return obj.applicationId },
		"ClientID":      func() any { return obj.clientId },
		"State":         func() any { return state },
		"Scope":         func() any { return obj.scope },
		"RedirectURL":   func() any { return obj.redirectUrl },
		"AuthBaseURL":   func() any { return obj.authBaseUrl },
	}

	child, err := parseFile(parent.Funcs(childFuncs), obj.templates, TEMPL_SHOW_LOGIN)
	if err != nil {
		http.Error(w, fmt.Sprintf("template embedded parsing error: %s", err), http.StatusInternalServerError)
		return
	}

	if err = child.ExecuteTemplate(w, "layout", obj.Data); err != nil {
		http.Error(w, fmt.Sprintf("template execution error: %s", err), http.StatusInternalServerError)
		return
	}
}

func (obj *AuthClient) loginResultHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}

	r.ParseForm()
	getVal := func(key string) *string {
		if !r.Form.Has(key) {
			return nil
		}
		value := r.Form.Get(key)
		return &value
	}

	// Validate user info. This requires specific parsing because its a JSON object
	uistr := getVal("user_info")
	if uistr == nil || *uistr == "" {
		http.Error(w, "invalid user_info data", http.StatusUnprocessableEntity)
		return
	}

	var ui auth.UserAccount
	if err := json.Unmarshal([]byte(*uistr), &ui); err != nil {
		http.Error(w, fmt.Sprintf("invalid user_info data: %s", err), http.StatusUnprocessableEntity)
		return
	}

	var (
		rc    bool
		str   *string
		stexp int
	)
	if str = getVal("require_company"); str != nil {
		rc, _ = strconv.ParseBool(*str)
	}

	if str = getVal("session_expiry"); str != nil {
		stexp, _ = strconv.Atoi(*str)
	}

	oad := OAuthData{
		Type:           getVal("type"),
		ApplicationID:  getVal("application_id"),
		Domains:        getVal("domains"),
		State:          getVal("state"),
		Code:           getVal("code"),
		RedirectURL:    getVal("redirect_url"),
		RequireCompany: rc,
		UserInfo:       &ui,
		SessionExpiry:  stexp,
	}

	// Validate application id
	if oad.ApplicationID == nil || *oad.ApplicationID == "" || *oad.ApplicationID != obj.applicationId {
		http.Error(w, "invalid application id or application id mismatch", http.StatusUnprocessableEntity)
		return
	}

	appId := obj.applicationId

	if oad.Code == nil || *oad.Code == "" {
		http.Error(w, "authorization code not found", http.StatusUnprocessableEntity)
		return
	}

	// Validate authorization code via API

	// Get state from cookie
	state, ckOK := getCookieValue(r, appId+"-state")
	if !ckOK {
		http.Error(w, "no cookies were found to process state", http.StatusUnprocessableEntity)
		return
	}

	if oad.State == nil || *oad.State == "" || *oad.State != state {
		http.Error(w, "invalid state or state mismatch", http.StatusUnprocessableEntity)
		return
	}

	if oad.UserInfo == nil {
		http.Error(w, "no user info", http.StatusUnprocessableEntity)
		return
	}

	// Store values in the cookies
	login := *oad.UserInfo.UserName
	sessionExpiry := obj.sessionMaxAge
	if oad.SessionExpiry != 0 {
		sessionExpiry = oad.SessionExpiry
	}

	// login
	obj.setCookie(w, appId+"-login", login, obj.cookieDefaultMaxAge)

	audiUrl, err := url.Parse(obj.redirectUrl)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid redirect url: %s", err), http.StatusUnprocessableEntity)
		return
	}
	aud := []string{
		audiUrl.Scheme + "://" + audiUrl.Host,
	}

	// Get device id. Page should have issued it already. But if not yet issued, create
	deviceId, exists := getCookieValue(r, appId+"-device")
	if !exists {
		deviceId = ksuid.New().String()
		obj.setCookie(w, appId+"-device", deviceId, 34560000)
	}

	// Prepare secret keys for JWT generation
	sk, err := sanitizeSecretKey(obj.jwtSecret)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid secret key: %s", err), http.StatusUnprocessableEntity)
		return
	}

	// Encode client id as verification id
	vfyEnc, err := encodeVerification(obj.clientId, sk)
	if err != nil {
		http.Error(w, fmt.Sprintf("verification encoding error: %s", err), http.StatusUnprocessableEntity)
		return
	}

	// Generate refresh token. This expires the same as the login cookie. Used to regenerate the session token when it expires
	refreshToken, err :=
		jwt.Sign(&CustomPayload{
			Payload: jwt.Payload{
				Issuer:         obj.authBaseUrl,
				ExpirationTime: jwtNowAdjust(obj.cookieDefaultMaxAge),
				NotBefore:      jwtNowAdjust(0),
				Audience:       jwt.Audience(aud),
				IssuedAt:       jwtNowAdjust(0),
			},
			UserName:      login,
			ApplicationID: obj.applicationId,
			DeviceID:      deviceId,
			Verification:  vfyEnc,
		}, jwt.NewHS256([]byte(sk)))
	if err != nil {
		http.Error(w, fmt.Sprintf("can't sign jwt: %s", err), http.StatusUnprocessableEntity)
		return
	}
	obj.setCookie(w, appId+"-refresh", string(refreshToken), obj.cookieDefaultMaxAge)

	// Generate session access token. This expires in the session max age
	accessToken, err :=
		jwt.Sign(&CustomPayload{
			Payload: jwt.Payload{
				Issuer:         obj.authBaseUrl,
				ExpirationTime: jwtNowAdjust(sessionExpiry),
				NotBefore:      jwtNowAdjust(0),
				Audience:       jwt.Audience(aud),
				IssuedAt:       jwtNowAdjust(0),
			},
			UserName:      login,
			ApplicationID: obj.applicationId,
			DeviceID:      deviceId,
			Verification:  vfyEnc,
		}, jwt.NewHS256([]byte(sk)))
	if err != nil {
		http.Error(w, fmt.Sprintf("can't sign jwt: %s", err), http.StatusUnprocessableEntity)
		return
	}

	obj.setCookie(w, appId+"-sessionid", string(accessToken), sessionExpiry)

	// Set a blank appdomain temporarily
	obj.setCookie(w, appId+"-appdomain", "", obj.cookieDefaultMaxAge)

	// Indicate that the page requires company or not
	// If a company requires company, this handler should
	// redirect to a change company page.
	obj.setCookie(w, appId+"-requires-company", strconv.FormatBool(oad.RequireCompany), obj.cookieDefaultMaxAge)

	// Delete the state cookie
	obj.setCookie(w, obj.applicationId+"-state", "", -1)

	if oad.RequireCompany {
		// Validate template, get cookies for later session update
		if oad.Domains != nil && *oad.Domains != "" {
			obj.setCookie(w, appId+"-domains", *oad.Domains, obj.cookieDefaultMaxAge)

			http.Redirect(w, r, obj.routePath+"/switch", http.StatusSeeOther)
			return
		}
	}

	// Redirect the page
	http.Redirect(w, r, obj.returnUrl, http.StatusFound)
}

func (obj *AuthClient) showSwitchCompany(w http.ResponseWriter, r *http.Request) {
	if obj.clientId == "" {
		http.Error(w, "client id is not set", http.StatusNoContent)
		return
	}
	if obj.applicationId == "" {
		http.Error(w, "application id is not set", http.StatusNoContent)
		return
	}

	userDomains, exists := getCookieValue(r, obj.applicationId+"-domains")
	if !exists || userDomains == "" {
		http.Error(w, "no company to switch to", http.StatusNoContent)
		return
	}

	parent, err := parseFile(template.New("main.html"), obj.templates, TEMPL_MAIN_LAYOUT)
	if err != nil {
		http.Error(w, fmt.Sprintf("template embedded parsing error: %s", err), http.StatusNoContent)
		return
	}

	// Insert a function to get the user domains array
	childFuncs := template.FuncMap{
		"FormSelectName": func() any { return obj.switchCompanyFormName },
		"UserDomains":    func() any { return strings.Split(userDomains, ",") },
		"ActionURL":      func() any { return obj.redirectUrl },
	}

	child, err := parseFile(parent.Funcs(childFuncs), obj.templates, TEMPL_SWITCH_COMPANY)
	if err != nil {
		http.Error(w, fmt.Sprintf("template embedded parsing error: %s", err), http.StatusNoContent)
		return
	}

	if err = child.ExecuteTemplate(w, "main.html", obj.Data); err != nil {
		http.Error(w, fmt.Sprintf("template execution error: %s", err), http.StatusNoContent)
		return
	}
}

func (obj *AuthClient) switchHandler(w http.ResponseWriter, r *http.Request) {
	appId := obj.applicationId
	// Validate switch parameters. Invalid values will continue to redirect to the redirect URL
	compId := r.FormValue(obj.switchCompanyFormName)
	if compId == "" {
		obj.setCookie(w, appId+"-appdomain", "", obj.cookieDefaultMaxAge)
		http.Redirect(w, r, obj.returnUrl, http.StatusFound)
		return
	}

	rcStr, exists := getCookieValue(r, appId+"-requires-company")
	if !exists {
		http.Redirect(w, r, obj.returnUrl, http.StatusFound)
		return
	}
	rc, _ := strconv.ParseBool(rcStr)
	if !rc {
		http.Redirect(w, r, obj.returnUrl, http.StatusFound)
		return
	}

	deviceId, exists := getCookieValue(r, appId+"-device")
	if !exists {
		http.Error(w, "no device id was set", http.StatusUnprocessableEntity)
		return
	}

	if obj.jwtSecret == "" {
		http.Error(w, "no secret has been set", http.StatusUnprocessableEntity)
		return
	}

	sessionId, exists := getCookieValue(r, appId+"-sessionid")
	if !exists {
		http.Error(w, "no session id has been set", http.StatusUnprocessableEntity)
		return
	}

	refreshToken, exists := getCookieValue(r, appId+"-refresh")
	if !exists {
		http.Error(w, "no refresh token has been set", http.StatusUnprocessableEntity)
		return
	}

	// Validate session id token and refresh token
	pl, err := isJwtValid(sessionId, obj.jwtSecret, true)
	if err != nil {
		http.Error(w, fmt.Sprintf("session id token error: %s", err), http.StatusUnprocessableEntity)
		return
	}
	if pl.UserName == "" {
		http.Error(w, "user has not logged in", http.StatusUnprocessableEntity)
		return
	}

	if _, err := isJwtValid(refreshToken, obj.jwtSecret, true); err != nil {
		http.Error(w, fmt.Sprintf("refresh token error: %s", err), http.StatusUnprocessableEntity)
		return
	}

	authUrl, err := url.Parse(obj.authBaseUrl)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid auth base url: %s", err), http.StatusUnprocessableEntity)
		return
	}

	audiUrl, err := url.Parse(obj.redirectUrl)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid redirect url: %s", err), http.StatusUnprocessableEntity)
		return
	}
	aud := []string{
		audiUrl.Scheme + "://" + audiUrl.Host,
	}
	// Prepare secret keys for JWT generation
	sk, err := sanitizeSecretKey(obj.jwtSecret)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid secret key: %s", err), http.StatusUnprocessableEntity)
		return
	}
	// Encode client id as verification id
	vfyEnc, err := encodeVerification(obj.clientId, sk)
	if err != nil {
		http.Error(w, fmt.Sprintf("verification encoding error: %s", err), http.StatusUnprocessableEntity)
		return
	}

	// Change token claims
	newAccessToken, err :=
		jwt.Sign(&CustomPayload{
			Payload: jwt.Payload{
				Issuer:         authUrl.Scheme + "://" + authUrl.Host,
				ExpirationTime: jwtNowAdjust(obj.sessionMaxAge),
				NotBefore:      jwtNowAdjust(0),
				Audience:       jwt.Audience(aud),
				IssuedAt:       jwtNowAdjust(0),
			},
			UserName:      pl.UserName,
			ApplicationID: obj.applicationId,
			DeviceID:      deviceId,
			Verification:  vfyEnc,
			Domain:        compId,
		}, jwt.NewHS256([]byte(sk)))
	if err != nil {
		http.Error(w, fmt.Sprintf("can't sign jwt: %s", err), http.StatusUnprocessableEntity)
		return
	}

	obj.setCookie(w, appId+"-sessionid", string(newAccessToken), obj.sessionMaxAge)

	// Generate refresh token. This expires the same as the login cookie. Used to regenerate the session token when it expires
	newRefreshToken, err :=
		jwt.Sign(&CustomPayload{
			Payload: jwt.Payload{
				Issuer:         authUrl.Scheme + "://" + authUrl.Host,
				ExpirationTime: jwtNowAdjust(obj.cookieDefaultMaxAge),
				NotBefore:      jwtNowAdjust(0),
				Audience:       jwt.Audience(aud),
				IssuedAt:       jwtNowAdjust(0),
			},
			UserName:      pl.UserName,
			ApplicationID: obj.applicationId,
			DeviceID:      deviceId,
			Verification:  vfyEnc,
			Domain:        compId,
		}, jwt.NewHS256([]byte(sk)))
	if err != nil {
		http.Error(w, fmt.Sprintf("can't sign jwt: %s", err), http.StatusUnprocessableEntity)
		return
	}

	obj.setCookie(w, appId+"-appdomain", compId, obj.cookieDefaultMaxAge)
	obj.setCookie(w, appId+"-refresh", string(newRefreshToken), obj.cookieDefaultMaxAge)

	http.Redirect(w, r, obj.returnUrl, http.StatusFound)
}
