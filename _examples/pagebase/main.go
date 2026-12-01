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
		pb.WithID("Example"),
		pb.WithName("Example App"),
		pb.WithVersion("v1.1.0"),
		pb.WithLayoutFile("templates/page.html"),
	)
	if !ok {
		for _, v := range pgSvr.GetMessages() {
			log.Println(v)
		}
		return
	}

	authCli = sdk.New(
		sdk.AuthClientConfig{
			OAuthApplicationID: "ExampleApp",
		})

	pgSvr.Router.Use(authCli.RefreshToken)

	authCli.RegisterRoutes(pgSvr.Router, "/oauth")

	// Page main template file
	pgSvr.AddTemplateFile("templates/prompt.html")
	pgSvr.AddTemplateFile("templates/datalogistics.html")

}
