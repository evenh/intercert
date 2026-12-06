package main

import (
	"github.com/evenh/intercert/cmd"
)

var (
	// Version is the release version. The release build sets it with -ldflags.
	Version = "DEV-SNAPSHOT"
	// Commit is the git commit. The release build sets it with -ldflags.
	Commit = "N/A"
)

func main() {
	cmd.Execute(Version, Commit)
}
