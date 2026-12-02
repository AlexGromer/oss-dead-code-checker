//go:build !commercial

package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/ossmcp"
)

func main() {
	os.Exit(runMCPMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runMCPMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet(ossmcp.ServerName, flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	graphPath := fsFlags.String("graph", "", "optional path to graph.json.gz (overrides DEADCODE_GRAPH_PACK)")
	headSHA := fsFlags.String("head", "", "optional current git HEAD SHA for freshness checks")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if fsFlags.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: takes no positional arguments and is an MCP stdio server (got %q)\n", ossmcp.ServerName, fsFlags.Arg(0))
		return 2
	}
	srv := ossmcp.NewServer(core.NewCommunityGate(core.DLPLocalOpen), *graphPath, *headSHA, stderr)
	if err := srv.ServeStdio(stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "fatal: %v\n", err)
		return 1
	}
	return 0
}
