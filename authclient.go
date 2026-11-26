package authclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	auth "github.com/NarsilWorks-Inc/appcore/api/dto"
	"github.com/go-chi/chi"
)

type AuthClient struct {
	path           string
	authBaseUrl    string
	redirectUrl    string
	applicationId  string
	cookieSameSite http.SameSite
	cookiePath     string
	cookieMaxAge   int
	cookieDomain   string
}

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
	cma := cfg.CookieMaxAge
	if cma == 0 {
		cma = 1296000 // 15 days
	}

	return &AuthClient{
		path:           cfg.Path,
		authBaseUrl:    cfg.AuthBaseURL,
		applicationId:  cfg.ApplicationID,
		cookieSameSite: css,
		cookiePath:     cp,
		cookieMaxAge:   cma,
		cookieDomain:   cfg.CookieDomain,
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
	quoted, login := quotedCookieValue(*oad.UserInfo.UserName)
	http.SetCookie(w,
		&http.Cookie{
			Name:     *oad.ApplicationID + "-login",
			Quoted:   quoted,
			Value:    login,
			SameSite: obj.cookieSameSite,
			Path:     obj.path,
			MaxAge:   obj.cookieMaxAge, // 15 days
			Domain:   obj.cookieDomain,
			HttpOnly: true,
		})

	quoted, appdomain := quotedCookieValue(*oad.UserInfo.UserName)
	http.SetCookie(w,
		&http.Cookie{
			Name:     *oad.ApplicationID + "-appdomain",
			Quoted:   quoted,
			Value:    login,
			SameSite: obj.cookieSameSite,
			Path:     obj.path,
			MaxAge:   obj.cookieMaxAge, // 15 days
			HttpOnly: true,
		})

	// Standard cookies and refresh tokens at least 15 days
	p.SetPageCookie(w, "appdomain", jwti.Domain, pb.Domain(*pgSvr.Settings.CookieDomain), pb.MaxAge(1296000))

	// Standard token result
	p.SetPageCookie(w, "refresh", tkn.RefreshToken, pb.Domain(*pgSvr.Settings.CookieDomain), pb.MaxAge(1296000))

	// Access token expires as set by the expires in
	// The sessionid access token is the resource token.
	// This will be used for the resource's own API (not AppCore or any authorization server)
	p.SetPageCookie(w, "sessionid", tkn.AccessToken, pb.Domain(*pgSvr.Settings.CookieDomain), pb.MaxAge(tkn.ExpiresIn))

	// Redirect the page
	http.Redirect(w, r, obj.redirectUrl, http.StatusFound)
}

func SetCookie(w http.ResponseWriter, name, value, domain string) {
	fidx := strings.Index(value, `"`)
	lidx := strings.LastIndex(value, `"`)
	if fidx != -1 || lidx != -1 {
		value = strings.ReplaceAll(value, `"`, "")
	}
	cookie := http.Cookie{
		Name:     name,
		Quoted:   fidx != -1 && lidx != -1,
		Value:    value,
		SameSite: http.SameSiteLaxMode,
		Path:     "/",
		Domain:   "",
		MaxAge:   1296000, // 15 days
		HttpOnly: true,
	}
	http.SetCookie(w, &cookie)
}

func quotedCookieValue(value string) (bool, string) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) == 1 {
		return false
	}
	fidx := value[0:1]
	lidx := value[len(value)-1:]
	quoted := fidx == `"` && lidx == `"`
	if quoted {
		value = strings.ReplaceAll(value, `"`, "")
	}
	return quoted, value
}
