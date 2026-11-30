package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func main() {
	repo := flag.String("repo", "", "explicitly authorized private owner/repository")
	flag.Parse()
	evidence, err := poc.CheckSandbox(context.Background(), *repo, os.Getenv("CI_FLEET_INSTALLATION_TOKEN"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "P00 sandbox preflight:", err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(evidence); err != nil {
		os.Exit(1)
	}
}
