package main

import (
	"context"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	sdk "github.com/NarsilWorks-Inc/appcore-sdk"
	pb "github.com/NarsilWorks-Inc/pagebase"
)

var (
	authCli     *sdk.AuthClient
	permissions map[string][]string
	rw          sync.RWMutex
	isOn        atomic.Bool
)

func main() {
	pgSvr, ok := pb.Create(
		pb.WithVersion("v1.0.0"),
	)
	if !ok {
		for _, v := range pgSvr.GetMessages() {
			log.Println(v)
		}
		return
	}

	// The following secret has been generated and copied. The server does not store the secret plainly. It is stored encrypted.
	// The verification code can be generated locally with application id by secret
	//
	// aujXCxLR1ajkBlwZbQNh5gUBqRNF2sFVWeESTrY_9UE (TESTAPP secret)
	// JEt/SynkwA+7TP9G+RzXcOJwSPvapDpfAEKDfRVx1rRZptwfZw/oh+aJviwrmg/MmjMKxjlhJQ (TESTAPP VerificationCode)
	stg := pgSvr.Settings
	if stg == nil {
		log.Println("Configuration settings are not present")
		return
	}

	secret := "aujXCxLR1ajkBlwZbQNh5gUBqRNF2sFVWeESTrY_9UE"
	if si := stg.GetSecretInfo("DEFAULT"); si != nil {
		secret = si.Value
	}

	tranId := "2sYegqer1VcDl7UI6VdPINCZY90"
	if si := stg.GetSecretInfo("TRANID"); si != nil {
		tranId = si.Value
	}

	// Initialize the authentication client
	var err error
	authCli, err = sdk.New(
		sdk.AuthClientConfig{
			AuthBaseUrl:        "https://appcore-dev.vdimdci.com.ph",
			AuthAPIUrl:         "https://appcore-dev.vdimdci.com.ph/api",
			OAuthApplicationID: pgSvr.ID,
			OAuthClientID:      tranId,
			OAuthRedirectURL:   "http://localhost:15000/oauth/result",
			Data:               pb.Page{},
			JWTSecret:          secret,
			ReturnUrl:          "http://localhost:15000/",
			CookieSameSite:     http.SameSiteLaxMode,
		})
	if err != nil {
		log.Printf("Error: %s", err.Error())
		return
	}

	// Use the refresh token middleware to automatically refresh when the session id expires
	pgSvr.Router.Use(authCli.RefreshToken, getPermissions)

	// Register internal authentication client routes.
	// In this example, the route would be /oauth/*
	authCli.RegisterRoutes(pgSvr.Router, "/oauth")

	// Create a timer to "expire" the permissions retrieved
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		isOn.Store(true)
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop() // Always stop the ticker to prevent memory leaks
		for {
			select {
			case <-ticker.C:
				newState := !isOn.Load()
				isOn.Store(newState)
			case <-ctx.Done():
				return
			}
		}
	}()

	// Serve
	pgSvr.Serve()
}

func getPermissions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		// If the gate is not on, by pass getting permissions
		if !isOn.Load() {
			next.ServeHTTP(w, r)
			return
		}

		rw.Lock()
		defer rw.Unlock()
		var err error
		permissions, err = authCli.GetPermissions(r)
		if err != nil {
			log.Printf("Get Permissions Error: %s\n", err)
			next.ServeHTTP(w, r)
			return
		}
		isOn.Store(false)
		log.Println(permissions)
		next.ServeHTTP(w, r)
	})
}
