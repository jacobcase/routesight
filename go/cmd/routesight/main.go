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
		if err.Error() != "" && !exitcode.IsSilentExit(code, reason) {
			out.Errf("error (%s): %s\n", reason, err.Error())
		}
		os.Exit(code)
	}
}
