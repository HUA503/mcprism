package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/HUA503/mcprism/internal/config"
	"github.com/HUA503/mcprism/internal/inventory"
	"github.com/HUA503/mcprism/internal/rules"
	"github.com/HUA503/mcprism/internal/ui"
	"github.com/spf13/cobra"
)

var errInventoryDrift = errors.New("MCP inventory differs from the saved lock")
var errInventoryIncomplete = errors.New("MCP inventory enumeration is incomplete")

func inventoryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inventory",
		Short: "Save or verify a trusted snapshot of MCP server definitions",
		Long: "Inventory commands connect to the target and enumerate MCP tools, resources, resource templates, and prompts.\n" +
			"They do not invoke tools. For stdio targets they launch the configured process;\n" +
			"review the target first and use a sandbox for untrusted servers.",
	}
	cmd.AddCommand(inventorySaveCmd(), inventoryVerifyCmd())
	return cmd
}

func inventorySaveCmd() *cobra.Command {
	var output, transport string
	var timeout time.Duration
	var force, requireComplete bool
	cmd := &cobra.Command{
		Use:   "save <target>",
		Short: "Save a privacy-preserving lock of a server's MCP definitions",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if output == "" {
				return fmt.Errorf("--output is required")
			}
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be positive")
			}
			if err := validateInventoryTransport(transport); err != nil {
				return err
			}
			server, snapshot, warnings, err := enumerateForInventory(args[0], transport, timeout)
			if err != nil {
				return err
			}
			lock, err := inventory.NewSnapshot(server.Name, snapshot)
			if err != nil {
				return err
			}
			printInventoryWarnings(warnings)
			if requireComplete && len(warnings) > 0 {
				return errInventoryIncomplete
			}
			if err := inventory.Save(output, lock, force); err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "Saved MCP inventory for %q (%d tools, %d resources, %d resource templates, %d prompts) to %s\n",
				lock.Server, len(lock.Tools), len(lock.Resources), len(lock.ResourceTemplates), len(lock.Prompts), output)
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "path for the new lock file")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing lock file after reviewing the changes")
	cmd.Flags().BoolVar(&requireComplete, "require-complete", false, "do not write a lock if enumeration has warnings")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "connection and enumeration timeout")
	cmd.Flags().StringVar(&transport, "transport", "", "force transport for URL targets: http|sse")
	return cmd
}

func inventoryVerifyCmd() *cobra.Command {
	var baseline, transport, format string
	var timeout time.Duration
	var requireComplete bool
	cmd := &cobra.Command{
		Use:   "verify <target>",
		Short: "Fail if a server's MCP definitions differ from a saved lock",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return fmt.Errorf("invalid --format %q (expected text or json)", format)
			}
			if baseline == "" {
				return fmt.Errorf("--baseline is required")
			}
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be positive")
			}
			if err := validateInventoryTransport(transport); err != nil {
				return err
			}
			previous, err := inventory.Load(baseline)
			if err != nil {
				return err
			}
			server, snapshot, warnings, err := enumerateForInventory(args[0], transport, timeout)
			if err != nil {
				return err
			}
			current, err := inventory.NewSnapshot(server.Name, snapshot)
			if err != nil {
				return err
			}
			changes, err := inventory.Compare(previous, current)
			if err != nil {
				return err
			}
			if format == "json" {
				warnings = redactInventoryWarnings(warnings)
				output := struct {
					SchemaVersion int                `json:"schemaVersion"`
					Server        string             `json:"server"`
					Matched       bool               `json:"matched"`
					ChangeCount   int                `json:"changeCount"`
					Changes       []inventory.Change `json:"changes"`
					Warnings      []string           `json:"warnings"`
				}{
					SchemaVersion: 1, Server: current.Server, Matched: len(changes) == 0,
					ChangeCount: len(changes), Changes: changes, Warnings: warnings,
				}
				if output.Changes == nil {
					output.Changes = []inventory.Change{}
				}
				if output.Warnings == nil {
					output.Warnings = []string{}
				}
				if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
					return fmt.Errorf("write inventory JSON: %w", err)
				}
				if len(changes) > 0 {
					return errInventoryDrift
				}
				if requireComplete && len(warnings) > 0 {
					return errInventoryIncomplete
				}
				return nil
			}
			if len(changes) == 0 {
				if requireComplete && len(warnings) > 0 {
					printInventoryWarnings(warnings)
					return errInventoryIncomplete
				}
				fmt.Fprintf(os.Stdout, "MCP inventory matches the saved lock for %q (%d tools, %d resources, %d resource templates, %d prompts)\n",
					current.Server, len(current.Tools), len(current.Resources), len(current.ResourceTemplates), len(current.Prompts))
				printInventoryWarnings(warnings)
				return nil
			}
			for _, change := range changes {
				switch change.Kind {
				case "changed":
					fmt.Fprintf(os.Stdout, "CHANGED %q  %s -> %s\n", ui.SafeText(change.Name), shortFingerprint(change.Previous), shortFingerprint(change.Current))
				case "added":
					fmt.Fprintf(os.Stdout, "ADDED   %q  %s\n", ui.SafeText(change.Name), shortFingerprint(change.Current))
				case "removed":
					fmt.Fprintf(os.Stdout, "REMOVED %q  %s\n", ui.SafeText(change.Name), shortFingerprint(change.Previous))
				case "coverage":
					fmt.Fprintf(os.Stdout, "COVERAGE %q  %s -> %s\n", ui.SafeText(change.Name), change.Previous, change.Current)
				}
			}
			printInventoryWarnings(warnings)
			fmt.Fprintf(os.Stdout, "%d MCP inventory change(s) detected\n", len(changes))
			return errInventoryDrift
		},
	}
	cmd.Flags().StringVar(&baseline, "baseline", "", "saved MCP inventory lock file")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "connection and enumeration timeout")
	cmd.Flags().StringVar(&transport, "transport", "", "force transport for URL targets: http|sse")
	cmd.Flags().StringVar(&format, "format", "text", "output format: text|json")
	cmd.Flags().BoolVar(&requireComplete, "require-complete", false, "exit non-zero when enumeration has warnings")
	return cmd
}

func redactInventoryWarnings(warnings []string) []string {
	redacted := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		redacted = append(redacted, rules.RedactSecrets(warning))
	}
	return redacted
}

func enumerateForInventory(target, transport string, timeout time.Duration) (*config.Server, inventory.Snapshot, []string, error) {
	servers, _, err := collectMany([]string{target}, transport)
	if err != nil {
		return nil, inventory.Snapshot{}, nil, fmt.Errorf("resolve inventory target: %s", rules.RedactSecrets(err.Error()))
	}
	if len(servers) != 1 {
		return nil, inventory.Snapshot{}, nil, fmt.Errorf("inventory requires exactly one MCP server (found %d)", len(servers))
	}
	server := servers[0]
	in := probeServer(context.Background(), server, timeout, false)
	if in.ConnectErr != nil {
		return nil, inventory.Snapshot{}, nil, fmt.Errorf("connect to MCP server: %s", rules.RedactSecrets(in.ConnectErr.Error()))
	}
	surfaces := map[string]bool{"tools": true, "resources": true, "resourceTemplates": true, "prompts": true}
	var warnings []string
	for _, enumErr := range in.EnumErr {
		switch {
		case strings.HasPrefix(enumErr, "tools/list:"):
			return nil, inventory.Snapshot{}, nil, fmt.Errorf("could not enumerate a complete MCP inventory: %s", rules.RedactSecrets(enumErr))
		case strings.HasPrefix(enumErr, "resources/list:"):
			surfaces["resources"] = false
			warnings = append(warnings, enumErr)
		case strings.HasPrefix(enumErr, "resources/templates/list:"):
			surfaces["resourceTemplates"] = false
			warnings = append(warnings, enumErr)
		case strings.HasPrefix(enumErr, "prompts/list:"):
			surfaces["prompts"] = false
			warnings = append(warnings, enumErr)
		}
	}
	return server, inventory.Snapshot{
		Tools: in.Tools, Resources: in.Resources, ResourceTemplates: in.ResourceTemplates,
		Prompts: in.Prompts, Surfaces: surfaces,
	}, warnings, nil
}

func printInventoryWarnings(warnings []string) {
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "Warning: incomplete inventory: %s\n", ui.SafeText(rules.RedactSecrets(warning)))
	}
}

func validateInventoryTransport(transport string) error {
	if transport != "" && !strings.EqualFold(transport, "http") && !strings.EqualFold(transport, "sse") {
		return fmt.Errorf("invalid --transport %q (expected http or sse)", transport)
	}
	return nil
}

func shortFingerprint(sum string) string {
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}
