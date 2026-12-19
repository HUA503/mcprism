package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/HUA503/mcprism/internal/config"
	"github.com/spf13/cobra"
)

var errNoDiscoveredServers = errors.New("no MCP servers found during config discovery")

func doctorCmd() *cobra.Command {
	var project string
	var projectOnly bool
	var requireComplete bool
	var requireServers bool
	var format string
	var client string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Explain which MCP configs mcprism discovers",
		Long: `Run the same static config discovery as 'mcprism scan' and list the
config files and server counts it finds. This command never launches a server
or connects to a URL. It honors environment variables used to locate client
configs, but does not resolve server credential variables.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if format != "table" && format != "json" {
				return fmt.Errorf("unknown format %q (expected table or json)", format)
			}
			projectDir := project
			if projectDir == "" {
				var err error
				projectDir, err = os.Getwd()
				if err != nil {
					return err
				}
			}
			projectDir, err := filepath.Abs(projectDir)
			if err != nil {
				return err
			}
			info, err := os.Stat(projectDir)
			if err != nil {
				return err
			}
			if !info.IsDir() {
				return fmt.Errorf("project path %q is not a directory", projectDir)
			}

			files, warnings, err := config.DiscoverWithWarnings(projectDir, !projectOnly)
			if err != nil {
				return err
			}
			files, warnings = filterDiscoveredClient(files, warnings, client)
			serverCount := 0
			for _, file := range files {
				serverCount += len(file.Servers)
			}
			var discoveryErr error
			switch {
			case requireComplete && len(warnings) > 0:
				discoveryErr = errDiscoveryIncomplete
			case requireServers && serverCount == 0:
				discoveryErr = errNoDiscoveredServers
			}
			if format == "json" {
				type configFile struct {
					Client      string `json:"client"`
					Scope       string `json:"scope"`
					ServerCount int    `json:"serverCount"`
					Path        string `json:"path"`
				}
				output := struct {
					Version             string                    `json:"version"`
					Project             string                    `json:"project"`
					GlobalClientConfigs bool                      `json:"globalClientConfigs"`
					FileCount           int                       `json:"fileCount"`
					ServerCount         int                       `json:"serverCount"`
					ConfigFiles         []configFile              `json:"configFiles"`
					Warnings            []config.DiscoveryWarning `json:"warnings"`
				}{
					Version:             version,
					Project:             projectDir,
					GlobalClientConfigs: !projectOnly,
					FileCount:           len(files),
					ServerCount:         serverCount,
					ConfigFiles:         make([]configFile, 0, len(files)),
					Warnings:            append(make([]config.DiscoveryWarning, 0, len(warnings)), warnings...),
				}
				for _, file := range files {
					output.ConfigFiles = append(output.ConfigFiles, configFile{
						Client: file.Client, Scope: file.Scope,
						ServerCount: len(file.Servers), Path: file.Path,
					})
				}
				encoder := json.NewEncoder(os.Stdout)
				encoder.SetIndent("", "  ")
				if err := encoder.Encode(output); err != nil {
					return err
				}
				return discoveryErr
			}

			fmt.Printf("mcprism %s · config discovery\n", version)
			fmt.Printf("Project: %s\n", projectDir)
			if name := strings.TrimSpace(client); name != "" {
				fmt.Printf("Client filter: %q\n", name)
			}
			if projectOnly {
				fmt.Println("Global client configs: skipped")
			} else {
				fmt.Println("Global client configs: included")
			}
			fmt.Printf("Found %d config file(s) with %d MCP server(s).\n", len(files), serverCount)
			for _, file := range files {
				fmt.Printf("  %s · %s · %d server(s)\n    %s\n",
					file.Client, file.Scope, len(file.Servers), file.Path)
			}
			if len(warnings) > 0 {
				fmt.Printf("Warnings: %d config path(s) could not be inspected or parsed.\n", len(warnings))
				for _, warning := range warnings {
					fmt.Printf("  %s · %s\n    %s\n    %s\n",
						warning.Client, warning.Scope, warning.Path, warning.Message)
				}
			}
			if len(files) == 0 {
				fmt.Println("No supported MCP configs with servers were found.")
				if projectOnly {
					fmt.Println("Try without --project-only to include user and system configs.")
				}
				fmt.Println("Try 'mcprism scan path/to/config.json', or run 'mcprism demo' to explore the built-in examples.")
			}
			return discoveryErr
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project directory for project-level config discovery")
	cmd.Flags().BoolVar(&projectOnly, "project-only", false, "discover project configs only (skip global client configs)")
	cmd.Flags().StringVar(&client, "client", "", "show discovery results for one client")
	cmd.Flags().BoolVar(&requireComplete, "require-complete", false, "exit non-zero when config discovery has warnings")
	cmd.Flags().BoolVar(&requireServers, "require-servers", false, "exit non-zero when no MCP servers are found")
	cmd.Flags().StringVarP(&format, "format", "f", "table", "output format: table|json")
	return cmd
}

func filterDiscoveredClient(files []*config.ClientFile, warnings []config.DiscoveryWarning, client string) ([]*config.ClientFile, []config.DiscoveryWarning) {
	client = strings.TrimSpace(client)
	if client == "" {
		return files, warnings
	}
	matchingFiles := files[:0]
	for _, file := range files {
		if strings.EqualFold(file.Client, client) {
			matchingFiles = append(matchingFiles, file)
		}
	}
	matchingWarnings := warnings[:0]
	for _, warning := range warnings {
		if strings.EqualFold(warning.Client, client) {
			matchingWarnings = append(matchingWarnings, warning)
		}
	}
	return matchingFiles, matchingWarnings
}
