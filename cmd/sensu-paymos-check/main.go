package main

import (
	"context"
	"os"

	"github.com/Paymos-labs/sensu-paymos/internal/check"
)

var version = "dev"

func main() {
	os.Exit(check.Run(
		context.Background(),
		os.Args[1:],
		os.Stdin,
		os.Stdout,
		os.Stderr,
		check.Options{
			Version: version,
		},
	))
}
