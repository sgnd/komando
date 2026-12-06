package cli

import (
	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/version"
)

// versionCmd prints komando's version and home folder. Its JSON also
// gives the newest release komando heard of (data.newest, newest.go). It
// opens no store (opensNoStore): its output holds no secret.
func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the komando version and its home folder",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			startNewestCheck(cl) // in the background, at most once a day (newest.go)
			if cl.out.Format == "json" {
				cl.out.Print("version", versionAnswer(), nil) // data.newest for an app (newest.go)
				return nil
			}
			cl.out.Print("version", map[string]string{"version": version.Version, "home": store.Home()}, nil)
			return nil
		}),
	}
}
