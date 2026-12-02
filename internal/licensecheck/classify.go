// Package licensecheck enforces repository Go and Rust dependency license policy.
package licensecheck

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	// MaxLicenseFileBytes bounds license file reads from local module caches.
	MaxLicenseFileBytes = 1024 * 1024
)

// AllowedLicenses lists the SPDX identifiers permitted for first-party and third-party dependencies.
var AllowedLicenses = map[string]bool{
	"Apache-2.0":   true,
	"MIT":          true,
	"BSD-3-Clause": true,
	"BSD-2-Clause": true,
	"ISC":          true,
}

var deniedLicensePhrases = []struct {
	spdx   string
	phrase string
}{
	{spdx: "AGPL", phrase: "gnu affero general public license"},
	{spdx: "LGPL", phrase: "gnu lesser general public license"},
	{spdx: "LGPL-2.0", phrase: "gnu library general public license"},
	{spdx: "GPL", phrase: "gnu general public license"},
	{spdx: "MPL-2.0", phrase: "mozilla public license"},
	{spdx: "SSPL", phrase: "server side public license"},
	{spdx: "EPL", phrase: "eclipse public license"},
	{spdx: "CDDL", phrase: "common development and distribution license"},
	{spdx: "CC-BY-NC", phrase: "creative commons attribution-noncommercial"},
	{spdx: "WTFPL", phrase: "do what the fuck you want to public license"},
}

var licenseFileCandidates = []string{
	"license",
	"license.txt",
	"license.md",
	"licence",
	"licence.txt",
	"copying",
	"copying.txt",
}

// ClassifyLicenseText normalizes raw license text, fails closed on copyleft/restricted
// license grants, and returns sorted allowlisted SPDX license identifiers found in the text.
func ClassifyLicenseText(raw string) ([]string, error) {
	normalized := strings.Join(strings.Fields(strings.ToLower(raw)), " ")
	if normalized == "" {
		return nil, errors.New("empty license text")
	}
	for _, denied := range deniedLicensePhrases {
		if strings.Contains(normalized, denied.phrase) {
			return nil, fmt.Errorf("disallowed license %s detected", denied.spdx)
		}
	}

	var detected []string
	if isApache20(normalized) {
		detected = append(detected, "Apache-2.0")
	}
	if isMIT(normalized) {
		detected = append(detected, "MIT")
	}
	if bsdKind := classifyBSD(normalized); bsdKind != "" {
		detected = append(detected, bsdKind)
	}
	if isISC(normalized) {
		detected = append(detected, "ISC")
	}

	if len(detected) == 0 {
		return nil, errors.New("unrecognized or non-allowlisted license text")
	}
	sort.Strings(detected)
	return slices.Compact(detected), nil
}

func isApache20(normalized string) bool {
	if !strings.Contains(normalized, "apache license") || !strings.Contains(normalized, "version 2.0") {
		return false
	}
	return strings.Contains(normalized, "terms and conditions for use, reproduction, and distribution") ||
		strings.Contains(normalized, "www.apache.org/licenses/license-2.0")
}

func isMIT(normalized string) bool {
	return strings.Contains(normalized, "permission is hereby granted, free of charge") &&
		strings.Contains(normalized, "to deal in the software without restriction")
}

func classifyBSD(normalized string) string {
	if !strings.Contains(normalized, "redistribution and use in source and binary forms") ||
		!strings.Contains(normalized, "redistributions of source code must retain") ||
		!strings.Contains(normalized, "redistributions in binary form must reproduce") {
		return ""
	}
	if strings.Contains(normalized, "neither the name of") || strings.Contains(normalized, "may not be used to endorse or promote") {
		return "BSD-3-Clause"
	}
	return "BSD-2-Clause"
}

func isISC(normalized string) bool {
	return strings.Contains(normalized, "permission to use, copy, modify") &&
		strings.Contains(normalized, "provided that the above copyright notice and this permission notice appear in all copies")
}

// FindAndClassifyModuleDir locates the canonical root license file inside dir and classifies it.
func FindAndClassifyModuleDir(dir string) (string, []string, error) {
	if dir == "" {
		return "", nil, errors.New("module directory path is empty")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, fmt.Errorf("reading module directory %s: %w", dir, err)
	}
	byLower := make(map[string]string, len(entries))
	for _, entry := range entries {
		lower := strings.ToLower(entry.Name())
		if _, exists := byLower[lower]; !exists {
			byLower[lower] = entry.Name()
		}
	}
	var chosenName string
	for _, candidate := range licenseFileCandidates {
		if actual, ok := byLower[candidate]; ok {
			chosenName = actual
			break
		}
	}
	if chosenName == "" {
		return "", nil, fmt.Errorf("missing root LICENSE file in %s", dir)
	}
	fullPath := filepath.Join(dir, chosenName)
	data, err := readBoundedRegularFile(fullPath, MaxLicenseFileBytes)
	if err != nil {
		return "", nil, err
	}
	spdxIDs, err := ClassifyLicenseText(string(data))
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", chosenName, err)
	}
	return chosenName, spdxIDs, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("invalid license file size or mode: %s", path)
	}
	file, err := os.Open(path) // #nosec G304 -- reading license file inside resolved Go module directory.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("license file exceeds %d bytes: %s", maxBytes, path)
	}
	return data, nil
}
