package authclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	auth "github.com/NarsilWorks-Inc/appcore/api/dto"
	"github.com/gbrlsnchs/jwt/v3"
	"github.com/go-chi/chi"
	"github.com/segmentio/ksuid"
)

type (
	AuthClient struct {
		path                string
		authBaseUrl         string
		redirectUrl         string
		applicationId       string
		cookieSameSite      http.SameSite
		cookiePath          string
		cookieDomain        string
		cookieDefaultMaxAge int
		sessionMaxAge       int
		jwtSecret           string
		clientId            string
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
)

type OAuthData struct {
	Type          *string           `json:"type,omitempty"`
	ApplicationID *string           `json:"application_id,omitempty"`
	Domains       *string           `json:"domains,omitempty"`
	State         *string           `json:"state,omitempty"`
	Code          *string           `json:"code,omitempty"`
	RedirectURL   *string           `json:"redirect_url,omitempty"`
	UserInfo      *auth.UserAccount `json:"user_info,omitempty"`
}

func New(cfg AuthClientConfig) *AuthClient {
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
		jsk = "this-is-a-sample-hmac-secret-key"
	}

	return &AuthClient{
		path:                cfg.Path,
		authBaseUrl:         cfg.AuthBaseURL,
		applicationId:       cfg.ApplicationID,
		clientId:            cfg.ClientID,
		jwtSecret:           jsk,
		cookieSameSite:      css,
		cookiePath:          cp,
		cookieDefaultMaxAge: dma,
		cookieDomain:        cfg.CookieDomain,
		sessionMaxAge:       sma,
	}
}

func (obj *AuthClient) RegisterRoutes(r chi.Router) error {
	if obj.applicationId == "" {
		return fmt.Errorf("application id not set")
	}

	r.Get(obj.path+"/login", obj.showLogin)
	r.Post(obj.path+"/result", obj.resultHandler)
	return nil
}

func (obj *AuthClient) showLogin(w http.ResponseWriter, r *http.Request) {
	return
}

func (obj *AuthClient) resultHandler(w http.ResponseWriter, r *http.Request) {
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

	oad := OAuthData{
		Type:          getVal("type"),
		ApplicationID: getVal("application_id"),
		Domains:       getVal("domains"),
		State:         getVal("state"),
		Code:          getVal("code"),
		RedirectURL:   getVal("redirect_url"),
		UserInfo:      &ui,
	}

	// Validate application id
	if oad.ApplicationID == nil || *oad.ApplicationID == "" || *oad.ApplicationID != obj.applicationId {
		http.Error(w, "invalid application id or application id mismatch", http.StatusUnprocessableEntity)
		return
	}

	if oad.Code == nil || *oad.Code == "" {
		http.Error(w, "authorization code not found", http.StatusUnprocessableEntity)
		return
	}

	cks := r.Cookies()
	if len(cks) == 0 {
		http.Error(w, "no cookies were found to process state", http.StatusUnprocessableEntity)
	}

	// Get state from cookie
	state := ""
	for _, ck := range cks {
		if ck == nil || ck.Name != obj.applicationId+"-state" {
			continue
		}
		state = ck.Value
		break
	}

	if oad.State == nil || *oad.State == "" || *oad.State != state {
		http.Error(w, "invalid state or state mismatch", http.StatusUnprocessableEntity)
		return
	}

	// Store new cookies or write sessionStorage

	// login
	quoted, login := clearQuotedValue(*oad.UserInfo.UserName)
	http.SetCookie(w,
		&http.Cookie{
			Name:     *oad.ApplicationID + "-login",
			Quoted:   quoted,
			Value:    login,
			SameSite: obj.cookieSameSite,
			Path:     obj.path,
			MaxAge:   obj.cookieDefaultMaxAge,
			Domain:   obj.cookieDomain,
			HttpOnly: true,
		})

	// quoted, appdomain := quotedCookieValue(*oad.UserInfo.UserName)
	// http.SetCookie(w,
	// 	&http.Cookie{
	// 		Name:     *oad.ApplicationID + "-appdomain",
	// 		Quoted:   quoted,
	// 		Value:    login,
	// 		SameSite: obj.cookieSameSite,
	// 		Path:     obj.path,
	// 		MaxAge:   obj.cookieMaxAge, // 15 days
	// 		HttpOnly: true,
	// 	})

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

	// Get device id. Page should have issued it already. But if not yet issued, create
	deviceId, exists := getCookieValue(r, obj.applicationId+"-device")
	if !exists {
		http.SetCookie(w,
			&http.Cookie{
				Name:     *oad.ApplicationID + "-device",
				Value:    ksuid.New().String(),
				SameSite: obj.cookieSameSite,
				Path:     obj.path,
				MaxAge:   34560000,
				Domain:   obj.cookieDomain,
			})
	}

	sk, err := sanitizeSecretKey(obj.jwtSecret)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid secret key: %s", err), http.StatusUnprocessableEntity)
		return
	}

	vfyEnc, err := encodeVerification(obj.clientId, sk)
	if err != nil {
		http.Error(w, fmt.Sprintf("verification encoding error: %s", err), http.StatusUnprocessableEntity)
		return
	}

	// Generate session access token. This expires in the session max age
	accessToken, err :=
		jwt.Sign(&CustomPayload{
			Payload: jwt.Payload{
				Issuer:         authUrl.Scheme + "://" + authUrl.Host,
				ExpirationTime: jwtNowAdjust(obj.sessionMaxAge),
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
	http.SetCookie(w,
		&http.Cookie{
			Name:     *oad.ApplicationID + "-sessionid",
			Value:    string(accessToken),
			SameSite: obj.cookieSameSite,
			Path:     obj.path,
			MaxAge:   obj.sessionMaxAge,
			Domain:   obj.cookieDomain,
			HttpOnly: true,
		})

	// Generate refresh token. This expires the same as the login cookie. Used to regenerate the session token when it expires
	refreshToken, err :=
		jwt.Sign(&CustomPayload{
			Payload: jwt.Payload{
				Issuer:         authUrl.Scheme + "://" + authUrl.Host,
				ExpirationTime: jwtNowAdjust(obj.sessionMaxAge),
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
	http.SetCookie(w,
		&http.Cookie{
			Name:     *oad.ApplicationID + "-refresh",
			Value:    string(refreshToken),
			SameSite: obj.cookieSameSite,
			Path:     obj.path,
			MaxAge:   obj.cookieDefaultMaxAge,
			Domain:   obj.cookieDomain,
			HttpOnly: true,
		})

	// Standard cookies and refresh tokens at least 15 days
	//p.SetPageCookie(w, "appdomain", jwti.Domain, pb.Domain(*pgSvr.Settings.CookieDomain), pb.MaxAge(1296000))

	// Redirect the page
	http.Redirect(w, r, obj.redirectUrl, http.StatusFound)
}
