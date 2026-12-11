// Package inventory stores privacy-preserving fingerprints of MCP capabilities
// so users can detect changes between trusted reviews.
package inventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/HUA503/mcprism/internal/protocol"
)

const FormatVersion = 3

var snapshotSurfaces = []string{"tools", "resources", "resourceTemplates", "prompts"}

// Lock contains selected identifiers, availability, and fingerprints, never
// descriptions, schemas, annotations, metadata, resource URIs, or credentials.
type Lock struct {
	Version           int                      `json:"version"`
	Server            string                   `json:"server"`
	Surfaces          map[string]bool          `json:"surfaces,omitempty"`
	Tools             []ToolRecord             `json:"tools"`
	Resources         []ResourceRecord         `json:"resources,omitempty"`
	ResourceTemplates []ResourceTemplateRecord `json:"resourceTemplates,omitempty"`
	Prompts           []PromptRecord           `json:"prompts,omitempty"`
}

// DefinitionRecord identifies one MCP capability without storing its contents.
type DefinitionRecord struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type ToolRecord = DefinitionRecord
type ResourceRecord = DefinitionRecord
type ResourceTemplateRecord = DefinitionRecord
type PromptRecord = DefinitionRecord

// Snapshot contains one point-in-time enumeration. Surfaces distinguishes an
// empty list from a method the server does not implement or could not list.
type Snapshot struct {
	Tools             []protocol.Tool
	Resources         []protocol.Resource
	ResourceTemplates []protocol.ResourceTemplate
	Prompts           []protocol.Prompt
	Surfaces          map[string]bool
}

// Change describes a definition change or a change in enumeration coverage.
type Change struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Previous string `json:"previous,omitempty"`
	Current  string `json:"current,omitempty"`
}

// fingerprintInput is the complete MCP tool definition, including schemas,
// metadata, title, description, and annotations.
type fingerprintInput struct {
	Name         string `json:"name"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	InputSchema  string `json:"inputSchema"`
	OutputSchema string `json:"outputSchema"`
	Icons        string `json:"icons"`
	Annotations  string `json:"annotations"`
	Metadata     string `json:"metadata"`
}

type resourceFingerprintInput struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	MIMEType    string `json:"mimeType"`
	Icons       string `json:"icons"`
	Annotations string `json:"annotations"`
	Size        string `json:"size"`
	Metadata    string `json:"metadata"`
}

type resourceTemplateFingerprintInput struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	MIMEType    string `json:"mimeType"`
	Icons       string `json:"icons"`
	Annotations string `json:"annotations"`
	Metadata    string `json:"metadata"`
}

type promptArgumentFingerprintInput struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
	Icons       string `json:"icons"`
	Annotations string `json:"annotations"`
	Metadata    string `json:"metadata"`
}

type promptFingerprintInput struct {
	Name        string                           `json:"name"`
	Title       string                           `json:"title"`
	Description string                           `json:"description"`
	Arguments   []promptArgumentFingerprintInput `json:"arguments"`
	Icons       string                           `json:"icons"`
	Annotations string                           `json:"annotations"`
	Metadata    string                           `json:"metadata"`
}

// New fingerprints and sorts the tools for a server.
func New(server string, tools []protocol.Tool) (Lock, error) {
	return NewSnapshot(server, Snapshot{
		Tools: tools,
		Surfaces: map[string]bool{
			"tools": true, "resources": false, "resourceTemplates": false, "prompts": false,
		},
	})
}

// NewSnapshot fingerprints each MCP capability list. Availability is kept
// separately so an unavailable method cannot be confused with a valid empty list.
func NewSnapshot(server string, snapshot Snapshot) (Lock, error) {
	if server == "" {
		return Lock{}, fmt.Errorf("server name is empty")
	}
	out := Lock{
		Version: FormatVersion, Server: server,
		Surfaces:          make(map[string]bool, len(snapshotSurfaces)),
		Tools:             make([]ToolRecord, 0, len(snapshot.Tools)),
		Resources:         make([]ResourceRecord, 0, len(snapshot.Resources)),
		ResourceTemplates: make([]ResourceTemplateRecord, 0, len(snapshot.ResourceTemplates)),
		Prompts:           make([]PromptRecord, 0, len(snapshot.Prompts)),
	}
	for _, surface := range snapshotSurfaces {
		available, ok := snapshot.Surfaces[surface]
		if !ok {
			return Lock{}, fmt.Errorf("enumeration status for %q is missing", surface)
		}
		out.Surfaces[surface] = available
		if !available && snapshotItemCount(snapshot, surface) > 0 {
			return Lock{}, fmt.Errorf("surface %q has definitions but is marked unavailable", surface)
		}
	}
	if !out.Surfaces["tools"] {
		return Lock{}, fmt.Errorf("tools/list must be available to create an inventory")
	}
	for _, tool := range snapshot.Tools {
		if tool.Name == "" {
			return Lock{}, fmt.Errorf("tool has an empty name; refusing to create an incomplete lock")
		}
		input, err := canonicalJSON(tool.InputSchema)
		if err != nil {
			return Lock{}, fmt.Errorf("tool %q input schema: %w", tool.Name, err)
		}
		output, err := canonicalJSON(tool.OutputSchema)
		if err != nil {
			return Lock{}, fmt.Errorf("tool %q output schema: %w", tool.Name, err)
		}
		annotations, err := canonicalJSON(tool.Annotations)
		if err != nil {
			return Lock{}, fmt.Errorf("tool %q annotations: %w", tool.Name, err)
		}
		icons, err := canonicalJSON(tool.Icons)
		if err != nil {
			return Lock{}, fmt.Errorf("tool %q icons: %w", tool.Name, err)
		}
		metadata, err := canonicalJSON(tool.Metadata)
		if err != nil {
			return Lock{}, fmt.Errorf("tool %q metadata: %w", tool.Name, err)
		}
		material, err := json.Marshal(fingerprintInput{
			Name: tool.Name, Title: tool.Title, Description: tool.Description,
			InputSchema: input, OutputSchema: output, Icons: icons, Annotations: annotations, Metadata: metadata,
		})
		if err != nil {
			return Lock{}, fmt.Errorf("fingerprint tool %q: %w", tool.Name, err)
		}
		out.Tools = append(out.Tools, hashRecord(tool.Name, material))
	}
	for _, resource := range snapshot.Resources {
		if resource.URI == "" {
			return Lock{}, fmt.Errorf("resource has an empty URI; refusing to create an incomplete lock")
		}
		identity := opaqueIdentity("resource", resource.URI)
		annotations, err := canonicalJSON(resource.Annotations)
		if err != nil {
			return Lock{}, fmt.Errorf("%s annotations: %w", identity, err)
		}
		icons, err := canonicalJSON(resource.Icons)
		if err != nil {
			return Lock{}, fmt.Errorf("%s icons: %w", identity, err)
		}
		size, err := canonicalJSON(resource.Size)
		if err != nil {
			return Lock{}, fmt.Errorf("%s size: %w", identity, err)
		}
		metadata, err := canonicalJSON(resource.Metadata)
		if err != nil {
			return Lock{}, fmt.Errorf("%s metadata: %w", identity, err)
		}
		material, err := json.Marshal(resourceFingerprintInput{
			URI: resource.URI, Name: resource.Name, Title: resource.Title,
			Description: resource.Description, MIMEType: resource.MIMEType,
			Icons: icons, Annotations: annotations, Size: size, Metadata: metadata,
		})
		if err != nil {
			return Lock{}, fmt.Errorf("fingerprint %s: %w", identity, err)
		}
		out.Resources = append(out.Resources, hashRecord(identity, material))
	}
	for _, resource := range snapshot.ResourceTemplates {
		if resource.URITemplate == "" {
			return Lock{}, fmt.Errorf("resource template has an empty URI template; refusing to create an incomplete lock")
		}
		identity := opaqueIdentity("resource-template", resource.URITemplate)
		annotations, err := canonicalJSON(resource.Annotations)
		if err != nil {
			return Lock{}, fmt.Errorf("%s annotations: %w", identity, err)
		}
		icons, err := canonicalJSON(resource.Icons)
		if err != nil {
			return Lock{}, fmt.Errorf("%s icons: %w", identity, err)
		}
		metadata, err := canonicalJSON(resource.Metadata)
		if err != nil {
			return Lock{}, fmt.Errorf("%s metadata: %w", identity, err)
		}
		material, err := json.Marshal(resourceTemplateFingerprintInput{
			URITemplate: resource.URITemplate, Name: resource.Name, Title: resource.Title,
			Description: resource.Description, MIMEType: resource.MIMEType,
			Icons: icons, Annotations: annotations, Metadata: metadata,
		})
		if err != nil {
			return Lock{}, fmt.Errorf("fingerprint %s: %w", identity, err)
		}
		out.ResourceTemplates = append(out.ResourceTemplates, hashRecord(identity, material))
	}
	for _, prompt := range snapshot.Prompts {
		if prompt.Name == "" {
			return Lock{}, fmt.Errorf("prompt has an empty name; refusing to create an incomplete lock")
		}
		annotations, err := canonicalJSON(prompt.Annotations)
		if err != nil {
			return Lock{}, fmt.Errorf("prompt %q annotations: %w", prompt.Name, err)
		}
		icons, err := canonicalJSON(prompt.Icons)
		if err != nil {
			return Lock{}, fmt.Errorf("prompt %q icons: %w", prompt.Name, err)
		}
		metadata, err := canonicalJSON(prompt.Metadata)
		if err != nil {
			return Lock{}, fmt.Errorf("prompt %q metadata: %w", prompt.Name, err)
		}
		arguments := make([]promptArgumentFingerprintInput, 0, len(prompt.Arguments))
		for _, arg := range prompt.Arguments {
			if arg.Name == "" {
				return Lock{}, fmt.Errorf("prompt %q has an argument with an empty name; refusing to create an incomplete lock", prompt.Name)
			}
			argAnnotations, err := canonicalJSON(arg.Annotations)
			if err != nil {
				return Lock{}, fmt.Errorf("prompt %q argument %q annotations: %w", prompt.Name, arg.Name, err)
			}
			argIcons, err := canonicalJSON(arg.Icons)
			if err != nil {
				return Lock{}, fmt.Errorf("prompt %q argument %q icons: %w", prompt.Name, arg.Name, err)
			}
			argMetadata, err := canonicalJSON(arg.Metadata)
			if err != nil {
				return Lock{}, fmt.Errorf("prompt %q argument %q metadata: %w", prompt.Name, arg.Name, err)
			}
			arguments = append(arguments, promptArgumentFingerprintInput{
				Name: arg.Name, Title: arg.Title, Description: arg.Description,
				Required: arg.Required, Icons: argIcons, Annotations: argAnnotations, Metadata: argMetadata,
			})
		}
		material, err := json.Marshal(promptFingerprintInput{
			Name: prompt.Name, Title: prompt.Title, Description: prompt.Description,
			Arguments: arguments, Icons: icons, Annotations: annotations, Metadata: metadata,
		})
		if err != nil {
			return Lock{}, fmt.Errorf("fingerprint prompt %q: %w", prompt.Name, err)
		}
		out.Prompts = append(out.Prompts, hashRecord(prompt.Name, material))
	}
	sortRecords(out.Tools)
	sortRecords(out.Resources)
	sortRecords(out.ResourceTemplates)
	sortRecords(out.Prompts)
	return out, nil
}

func snapshotItemCount(snapshot Snapshot, surface string) int {
	switch surface {
	case "tools":
		return len(snapshot.Tools)
	case "resources":
		return len(snapshot.Resources)
	case "resourceTemplates":
		return len(snapshot.ResourceTemplates)
	case "prompts":
		return len(snapshot.Prompts)
	default:
		return 0
	}
}

func hashRecord(name string, material []byte) DefinitionRecord {
	sum := sha256.Sum256(material)
	return DefinitionRecord{Name: name, SHA256: hex.EncodeToString(sum[:])}
}

func opaqueIdentity(kind, raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%s:%x", kind, sum[:16])
}

func recordLess(a, b DefinitionRecord) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.SHA256 < b.SHA256
}

func sortRecords(records []DefinitionRecord) {
	sort.Slice(records, func(i, j int) bool { return recordLess(records[i], records[j]) })
}

// Compare returns deterministic changes between two locks.
func Compare(previous, current Lock) ([]Change, error) {
	if err := Validate(previous); err != nil {
		return nil, fmt.Errorf("invalid baseline: %w", err)
	}
	if err := Validate(current); err != nil {
		return nil, fmt.Errorf("invalid current inventory: %w", err)
	}
	if previous.Server != current.Server {
		return nil, fmt.Errorf("lock is for server %q, but current target is %q", previous.Server, current.Server)
	}
	if previous.Version < current.Version {
		return nil, fmt.Errorf("baseline lock version %d does not track all current MCP metadata; recreate it with inventory save --force", previous.Version)
	}

	var changes []Change
	for _, surface := range snapshotSurfaces {
		oldAvailable := previous.Surfaces[surface]
		newAvailable := current.Surfaces[surface]
		if oldAvailable != newAvailable {
			oldState, newState := "unavailable", "unavailable"
			if oldAvailable {
				oldState = "available"
			}
			if newAvailable {
				newState = "available"
			}
			changes = append(changes, Change{Kind: "coverage", Name: surface, Previous: oldState, Current: newState})
			continue
		}
		if !oldAvailable {
			continue
		}
		changes = append(changes, compareRecords(surface, recordsFor(previous, surface), recordsFor(current, surface))...)
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Name != changes[j].Name {
			return changes[i].Name < changes[j].Name
		}
		if changes[i].Kind != changes[j].Kind {
			return changes[i].Kind < changes[j].Kind
		}
		if changes[i].Previous != changes[j].Previous {
			return changes[i].Previous < changes[j].Previous
		}
		return changes[i].Current < changes[j].Current
	})
	return changes, nil
}

func recordsFor(lock Lock, surface string) []DefinitionRecord {
	switch surface {
	case "tools":
		return lock.Tools
	case "resources":
		return lock.Resources
	case "resourceTemplates":
		return lock.ResourceTemplates
	case "prompts":
		return lock.Prompts
	default:
		return nil
	}
}

func compareRecords(surface string, previous, current []DefinitionRecord) []Change {
	oldByName := group(previous)
	newByName := group(current)
	names := make(map[string]bool, len(oldByName)+len(newByName))
	for name := range oldByName {
		names[name] = true
	}
	for name := range newByName {
		names[name] = true
	}

	var changes []Change
	for name := range names {
		oldCounts := counts(oldByName[name])
		newCounts := counts(newByName[name])
		var oldRemaining, newRemaining []string
		for hash, count := range oldCounts {
			match := min(count, newCounts[hash])
			oldCounts[hash] -= match
			newCounts[hash] -= match
		}
		for hash, count := range oldCounts {
			for range count {
				oldRemaining = append(oldRemaining, hash)
			}
		}
		for hash, count := range newCounts {
			for range count {
				newRemaining = append(newRemaining, hash)
			}
		}
		sort.Strings(oldRemaining)
		sort.Strings(newRemaining)
		pairs := min(len(oldRemaining), len(newRemaining))
		for i := 0; i < pairs; i++ {
			changes = append(changes, Change{Kind: "changed", Name: surface + ":" + name, Previous: oldRemaining[i], Current: newRemaining[i]})
		}
		for _, hash := range oldRemaining[pairs:] {
			changes = append(changes, Change{Kind: "removed", Name: surface + ":" + name, Previous: hash})
		}
		for _, hash := range newRemaining[pairs:] {
			changes = append(changes, Change{Kind: "added", Name: surface + ":" + name, Current: hash})
		}
	}
	return changes
}

// Validate checks the supported lock format and every fingerprint.
func Validate(lock Lock) error {
	if lock.Version < 1 || lock.Version > FormatVersion {
		return fmt.Errorf("unsupported lock version %d (supported: 1-%d)", lock.Version, FormatVersion)
	}
	if lock.Server == "" {
		return fmt.Errorf("server name is empty")
	}
	if lock.Version == 1 {
		if len(lock.Surfaces) > 0 || len(lock.Resources) > 0 || len(lock.ResourceTemplates) > 0 || len(lock.Prompts) > 0 {
			return fmt.Errorf("version 1 lock contains fields from a newer format")
		}
		return validateRecords("tool", lock.Tools)
	}
	for _, surface := range snapshotSurfaces {
		available, ok := lock.Surfaces[surface]
		if !ok {
			return fmt.Errorf("surface availability for %q is missing", surface)
		}
		if surface == "tools" && !available {
			return fmt.Errorf("tools surface must be available")
		}
		if !available && len(recordsFor(lock, surface)) > 0 {
			return fmt.Errorf("surface %q is unavailable but has definitions", surface)
		}
		if err := validateRecords(surface, recordsFor(lock, surface)); err != nil {
			return err
		}
	}
	return nil
}

func validateRecords(kind string, records []DefinitionRecord) error {
	for i, record := range records {
		if record.Name == "" {
			return fmt.Errorf("%s %d has an empty name", kind, i+1)
		}
		sum, err := hex.DecodeString(record.SHA256)
		if err != nil || len(sum) != sha256.Size {
			return fmt.Errorf("%s %q has an invalid SHA-256 fingerprint", kind, record.Name)
		}
	}
	return nil
}

// Load reads and validates a lock file.
func Load(path string) (Lock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Lock{}, fmt.Errorf("read lock file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var lock Lock
	if err := dec.Decode(&lock); err != nil {
		return Lock{}, fmt.Errorf("parse lock file %q: %w", path, err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		if err == nil {
			return Lock{}, fmt.Errorf("parse lock file %q: trailing JSON value", path)
		}
		return Lock{}, fmt.Errorf("parse lock file %q: %w", path, err)
	}
	if err := Validate(lock); err != nil {
		return Lock{}, fmt.Errorf("invalid lock file %q: %w", path, err)
	}
	return lock, nil
}

// Save writes a new lock with owner-only permissions. Existing files are
// preserved unless overwrite is explicitly requested.
func Save(path string, lock Lock, overwrite bool) error {
	if path == "" {
		return fmt.Errorf("output path is empty")
	}
	if err := Validate(lock); err != nil {
		return fmt.Errorf("refusing to write invalid lock: %w", err)
	}
	data, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return fmt.Errorf("encode lock file: %w", err)
	}
	data = append(data, '\n')
	if overwrite {
		return replaceAtomically(path, data)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create lock file %q: %w", path, err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("set lock file permissions: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write lock file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync lock file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close lock file: %w", err)
	}
	ok = true
	return nil
}

// replaceAtomically writes beside the destination, then renames the completed
// file over it. This keeps the previous lock intact on write errors and replaces
// a symlink itself instead of following it to a different file.
func replaceAtomically(path string, data []byte) error {
	dir := filepath.Dir(path)
	pattern := "." + filepath.Base(path) + ".tmp-*"
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return fmt.Errorf("create temporary lock file for %q: %w", path, err)
	}
	tmpPath := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("set temporary lock file permissions: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write temporary lock file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync temporary lock file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary lock file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace lock file %q: %w", path, err)
	}
	ok = true
	return nil
}

func canonicalJSON(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		if err == nil {
			return "", fmt.Errorf("multiple JSON values")
		}
		return "", err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func group(tools []DefinitionRecord) map[string][]string {
	out := make(map[string][]string)
	for _, tool := range tools {
		out[tool.Name] = append(out[tool.Name], tool.SHA256)
	}
	return out
}

func counts(values []string) map[string]int {
	out := make(map[string]int, len(values))
	for _, value := range values {
		out[value]++
	}
	return out
}
