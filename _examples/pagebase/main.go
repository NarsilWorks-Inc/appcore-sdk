package main

import (
	"log"

	sdk "github.com/NarsilWorks-Inc/appcore-sdk"
	pb "github.com/NarsilWorks-Inc/pagebase"
)

var (
	pgSvr   pb.PageBase
	authCli *sdk.AuthClient
)

func main() {
	var ok bool
	pgSvr, ok = pb.Create(
		pb.WithVersion("v1.0.0"),
	)
	if !ok {
		for _, v := range pgSvr.GetMessages() {
			log.Println(v)
		}
		return
	}

	// 1XG8jrMCwSUCMZsOs5jTmBm2THtLFHoXOLgPOWo2odo= (TESTAPP secret)
	// 8p4swhUIbOZNMWWgxRqMseG+5iUhMhQRjMHL4yTME0rg7m4TK7kn5iBpR96uYYbV3Px6bKsqNw (TESTAPP VerificationCode)

	authCli = sdk.New(
		sdk.AuthClientConfig{
			AuthBaseURL:        "https://appcore-dev.vdimdci.com.ph",
			OAuthApplicationID: "TESTAPP",
			OAuthClientID:      "2sYegqer1VcDl7UI6VdPINCZY90",
			OAuthRedirectURL:   "http://localhost:15000/oauth/result",
			Data:               pb.Page{},
			JWTSecret:          "1XG8jrMCwSUCMZsOs5jTmBm2THtLFHoXOLgPOWo2odo=",
		})

	pgSvr.Router.Use(authCli.RefreshToken)

	authCli.RegisterRoutes(pgSvr.Router, "/oauth")

	pgSvr.Serve()
}
