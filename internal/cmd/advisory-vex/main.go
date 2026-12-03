// Package main generates and validates OpenVEX v0.2.0 advisories from scan logs and releases.
package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/EpicBlackWolfZ/microfat/internal/vex"
)

const (
	dirMode        = 0o755
	fileMode       = 0o644
	decimalBase    = 10
	bitSize64      = 64
	checksumFields = 2
	sha256Len      = sha256.Size * 2

	defaultBaselinePath = ".config/vex-baseline.json"
	releaseDownloadURL  = "https://github.com/EpicBlackWolfZ/microfat/releases/download/"
)

type generateConfig struct {
	baselinePath  string
	reportDir     string
	checksumsPath string
	version       string
	outputPath    string
}

func resolveCreatedTime() (time.Time, error) {
	raw, ok := os.LookupEnv("SOURCE_DATE_EPOCH")
	if !ok {
		return time.Now().UTC(), nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, fmt.Errorf("invalid SOURCE_DATE_EPOCH %q: must be a signed integer unix timestamp", raw)
	}
	sec, err := strconv.ParseInt(trimmed, decimalBase, bitSize64)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid SOURCE_DATE_EPOCH %q: %w", raw, err)
	}
	return time.Unix(sec, 0).UTC(), nil
}

func readBoundedFile(path string) ([]byte, error) {
	// #nosec G304,G703 -- CLI caller explicitly selects OpenVEX input, baseline, checksums, or scan log paths.
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, vex.MaxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > vex.MaxDocumentBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte limit", path, vex.MaxDocumentBytes)
	}
	return data, nil
}

func writeAtomic(path string, data []byte) error {
	// #nosec G703 -- CLI caller explicitly chooses the output path.
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".openvex-tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(file.Name()) // #nosec G703 -- removes only owned temporary file.
	}()
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// #nosec G703 -- sets permissions only on owned temporary file before atomic rename.
	if err := os.Chmod(file.Name(), fileMode); err != nil {
		return err
	}
	return os.Rename(file.Name(), path) // #nosec G703 -- atomic replacement of requested output file.
}

func parseGenerateFlags(args []string) (generateConfig, error) {
	var cfg generateConfig
	flags := flag.NewFlagSet("advisory-vex generate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&cfg.baselinePath, "baseline", defaultBaselinePath, "OpenVEX v0.2.0 baseline JSON path")
	flags.StringVar(&cfg.reportDir, "report-dir", "", "optional directory containing govulncheck and cargo-audit .log files")
	flags.StringVar(&cfg.checksumsPath, "checksums", "", "optional release checksums.txt path")
	flags.StringVar(&cfg.version, "version", "", "optional release version")
	flags.StringVar(&cfg.outputPath, "output", "", "required output OpenVEX JSON path")
	if err := flags.Parse(args); err != nil {
		return generateConfig{}, err
	}
	if flags.NArg() > 0 {
		return generateConfig{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if strings.TrimSpace(cfg.outputPath) == "" {
		return generateConfig{}, fmt.Errorf("missing required --output path")
	}
	return cfg, nil
}

func collectFindings(reportDir string) ([]vex.Finding, error) {
	if strings.TrimSpace(reportDir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(reportDir)
	if err != nil {
		return nil, fmt.Errorf("read advisory report directory %q: %w", reportDir, err)
	}
	var logs []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		logs = append(logs, entry.Name())
	}
	slices.Sort(logs)

	var findings []vex.Finding
	for _, name := range logs {
		data, err := readBoundedFile(filepath.Join(reportDir, name))
		if err != nil {
			return nil, err
		}
		target := strings.TrimSuffix(name, ".log")
		var parsed []vex.Finding
		if name == "rust-source.log" || name == "published-rust-stubs.log" {
			parsed, err = vex.ParseCargoAuditLog(target, data)
		} else {
			parsed, err = vex.ParseGovulncheckLog(target, data)
		}
		if err != nil {
			return nil, err
		}
		findings = append(findings, parsed...)
	}
	return findings, nil
}

func collectProducts(checksumsPath, version string) ([]vex.ProductSpec, error) {
	if strings.TrimSpace(checksumsPath) == "" {
		return nil, nil
	}
	raw, err := readBoundedFile(checksumsPath)
	if err != nil {
		return nil, fmt.Errorf("read checksums %q: %w", checksumsPath, err)
	}
	ver := strings.TrimPrefix(strings.TrimSpace(version), "v")
	products := make([]vex.ProductSpec, 0)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != checksumFields {
			continue
		}
		digest, fileName := strings.ToLower(fields[0]), filepath.Base(fields[1])
		if !isLowerSHA256Hex(digest) || !isProductArtifact(fileName) {
			continue
		}
		purl := productPackageURL(fileName, ver)
		var id string
		if ver != "" {
			id = releaseDownloadURL + "v" + ver + "/" + fileName
		} else {
			id = "urn:microfat:artifact:" + fileName
		}
		products = append(products, vex.ProductSpec{
			ID:         id,
			PackageURL: purl,
			SHA256:     digest,
		})
	}
	slices.SortFunc(products, func(a, b vex.ProductSpec) int {
		if c := cmp.Compare(a.PackageURL, b.PackageURL); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return products, nil
}

func isLowerSHA256Hex(value string) bool {
	if len(value) != sha256Len {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && value == strings.ToLower(value)
}

func isProductArtifact(fileName string) bool {
	if strings.HasPrefix(fileName, "microfat_") && strings.HasSuffix(fileName, ".tar.gz") {
		return true
	}
	return strings.HasPrefix(fileName, "microfat-install_") &&
		!strings.HasSuffix(fileName, ".json") &&
		!strings.HasSuffix(fileName, ".sig")
}

func productPackageURL(fileName, ver string) string {
	arch := "unknown"
	switch {
	case strings.Contains(fileName, "_linux_amd64"):
		arch = "amd64"
	case strings.Contains(fileName, "_linux_arm64"):
		arch = "arm64"
	}
	name := "microfat"
	if strings.HasPrefix(fileName, "microfat-install_") {
		name = "microfat-install"
	}
	if ver == "" {
		return fmt.Sprintf("pkg:generic/%s?arch=%s&os=linux", name, arch)
	}
	return fmt.Sprintf("pkg:generic/%s@%s?arch=%s&os=linux", name, ver, arch)
}

func runGenerate(args []string) error {
	cfg, err := parseGenerateFlags(args)
	if err != nil {
		return err
	}
	created, err := resolveCreatedTime()
	if err != nil {
		return err
	}
	var baselineData []byte
	if strings.TrimSpace(cfg.baselinePath) != "" {
		baselineData, err = readBoundedFile(cfg.baselinePath)
		if err != nil {
			return fmt.Errorf("read VEX baseline %q: %w", cfg.baselinePath, err)
		}
	}
	findings, err := collectFindings(cfg.reportDir)
	if err != nil {
		return err
	}
	products, err := collectProducts(cfg.checksumsPath, cfg.version)
	if err != nil {
		return err
	}
	doc, err := vex.Generate(vex.GenerateOptions{
		Timestamp:      created,
		ReleaseVersion: cfg.version,
		BaselineData:   baselineData,
		Products:       products,
		Findings:       findings,
	})
	if err != nil {
		return err
	}
	encoded, err := vex.MarshalDocument(doc)
	if err != nil {
		return err
	}
	return writeAtomic(cfg.outputPath, encoded)
}

func runVerify(paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("usage: advisory-vex verify <openvex.json>...")
	}
	for _, path := range paths {
		data, err := readBoundedFile(path)
		if err != nil {
			return fmt.Errorf("read OpenVEX document %q: %w", path, err)
		}
		if _, err := vex.ReadDocument(data); err != nil {
			return fmt.Errorf("verify OpenVEX document %q: %w", path, err)
		}
	}
	return nil
}

func run(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "Error: usage: advisory-vex <generate|verify> [flags]")
		return 1
	}
	var err error
	switch args[0] {
	case "generate":
		err = runGenerate(args[1:])
	case "verify":
		err = runVerify(args[1:])
	default:
		err = fmt.Errorf("unknown subcommand %q (expected generate or verify)", args[0])
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Error:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}
