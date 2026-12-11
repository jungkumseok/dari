// Package cli holds the dari commands, their flags and their text. Service
// setup and file paths live here too, so that internal/client and
// internal/proto stay free of anything specific to Linux.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jungkumseok/dari/internal/control"
	"github.com/jungkumseok/dari/internal/proto"
)

var (
	errNotRunning = control.ErrNotRunning
	errPermission = control.ErrPermission
)

// Execute runs the dari command line and returns the exit code.
func Execute() int {
	e := &env{}
	root := &cobra.Command{
		Use:           "dari",
		Short:         "Publish services behind a hotspot or home router through a VPS you control",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.PersistentFlags().StringVar(&e.rootDir, "root-dir", "", "keep every file under this folder (for tests)")
	root.PersistentFlags().MarkHidden("root-dir")

	root.AddCommand(
		serverCmd(e),
		clientCmd(e),
		joinCmd(e),
		attachCmd(e),
		detachCmd(e),
		listCmd(e),
		leaveCmd(e),
		versionCmd(),
	)
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Prints the program and protocol versions",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "dari %s\nprotocol %s\n", proto.Version(), proto.ALPN)
		},
	}
}
