// Package examples embeds the small config and source samples used by `mcprism demo`.
package examples

import "embed"

// FS contains examples that are shipped inside the mcprism binary.
//
//go:embed clean.mcp.json vulnerable.mcp.json demo-sast/server.go.txt demo-sast/server.js demo-sast/server.py demo-sast/server.rs demo-sast/server.java demo-sast/server.kt demo-sast/server.swift demo-sast/server.cs demo-sast/server.rb demo-sast/server.php
var FS embed.FS
