package main

import (
	"os"

	"github.com/jacobcase/routesight/go/internal/cli/cmd"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
)

func main() {
	out := output.Std(false)
	root := cmd.NewRootCmd(out)
	if err := root.Execute(); err != nil {
		code, reason := exitcode.FromError(err)
		if err.Error() != "" && code != exitcode.DiffFound && code != exitcode.SigInt && code != exitcode.SigTerm {
			out.Errf("error (%s): %s\n", reason, err.Error())
		}
		os.Exit(code)
	}
}
