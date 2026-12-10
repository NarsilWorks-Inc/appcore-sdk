package main

import (
	"log"
	"net/http"

	sdk "github.com/NarsilWorks-Inc/appcore-sdk"
	pb "github.com/NarsilWorks-Inc/pagebase"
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
	authCli, err := sdk.New(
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
	pgSvr.Router.Use(authCli.RefreshToken)

	// Register internal authentication client routes.
	// In this example, the route would be /oauth/*
	authCli.RegisterRoutes(pgSvr.Router, "/oauth")

	// Serve
	pgSvr.Serve()
}
