package config

import (
	"errors"
	"strings"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/meta"
	v1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/spf13/cobra"
)

func getDeleteCmd(ks meta.IKubescape) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete [KEY...]",
		Short: "Delete cached configurations",
		Long:  ``,
		Args:  cobra.ArbitraryArgs,
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			used := make(map[string]bool, len(args))
			for _, a := range args {
				normalized := normalizeConfigKey(strings.TrimSpace(a))
				if normalized == "account" {
					normalized = "accountid"
				}
				used[normalized] = true
			}
			var remaining []string
			for _, key := range stringKeysToSlice(supportConfigSet) {
				if !used[normalizeConfigKey(key)] {
					remaining = append(remaining, key)
				}
			}
			return shared.CompleteValues(remaining)(cmd, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}
			return ks.DeleteCachedConfig(&v1.DeleteConfig{
				Keys: args,
			})
		},
	}
	cmd.AddCommand(getDeleteCacheCmd())
	return cmd
}
