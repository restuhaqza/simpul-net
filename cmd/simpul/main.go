// Command simpul checks the intent file that describes VPN policy: devices,
// prefixes, groups, IPsec tunnels, and the policies that use them.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/restuhaqza/simpul-net/internal/intent"
	"github.com/restuhaqza/simpul-net/internal/policy"
	"github.com/restuhaqza/simpul-net/internal/resolve"
)

// version is printed by "simpul version" and bumped when the tool ships.
const version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches one command and returns the process exit code: 0 on success,
// 1 when the intent is invalid, and 2 when the command itself is wrong.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "simpul: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `simpul manages IPsec VPN policy from an intent file.

usage:
  simpul validate <intent.yaml>   check an intent file and print its groups
  simpul version                  print the tool version
`)
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), "usage: simpul version") }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	fmt.Fprintf(stdout, "simpul version %s\n", version)
	return 0
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), "usage: simpul validate <intent.yaml>") }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	path := fs.Arg(0)

	in, err := intent.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "simpul validate: %v\n", err)
		return 1
	}

	problems := intent.Validate(in)
	problems = append(problems, policy.Check(in)...)
	intent.SortProblems(problems)

	resolutions, resolveErr := resolve.ResolveGroups(in)

	fmt.Fprintf(stdout, "intent: %s\n", path)
	fmt.Fprintf(stdout, "  devices=%d prefixes=%d groups=%d tunnels=%d policies=%d\n",
		len(in.Devices), len(in.Prefixes), len(in.Groups), len(in.Tunnels), len(in.Policies))

	if len(problems) > 0 || resolveErr != nil {
		fmt.Fprintln(stderr)
		for _, problem := range problems {
			fmt.Fprintf(stderr, "  - %s\n", problem)
		}
		var groupErr *resolve.Error
		if errors.As(resolveErr, &groupErr) {
			for _, problem := range groupErr.Problems {
				fmt.Fprintf(stderr, "  - %s\n", problem)
			}
		} else if resolveErr != nil {
			fmt.Fprintf(stderr, "  - %s\n", resolveErr)
		}
		fmt.Fprintf(stderr, "\nFAILED: intent is not valid\n")
		return 1
	}

	width := 0
	for _, resolution := range resolutions {
		if len(resolution.Group.Name) > width {
			width = len(resolution.Group.Name)
		}
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "resolved groups:")
	for _, resolution := range resolutions {
		fmt.Fprintf(stdout, "  %-*s  %s -> %d %s\n",
			width, resolution.Group.Name, resolution.Group.Selector,
			len(resolution.Prefixes), plural(len(resolution.Prefixes), "prefix", "prefixes"))
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "OK: intent is valid")
	return 0
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
