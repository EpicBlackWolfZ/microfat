package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/inputfile"
	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
	"github.com/EpicBlackWolfZ/microfat/internal/pack"
	"github.com/spf13/cobra"
)

const extractExecMode = 0o755

func newExtractCmd() *cobra.Command {
	var (
		outputPath  string
		targetLevel string
	)

	cmd := &cobra.Command{
		Use:          "extract <binary> -o <path|-> [--level <level>]",
		Short:        "Extract a verified embedded variant ELF payload without modifying source metadata",
		SilenceUsage: true,
		Long: `Extract and SHA-256-verify an embedded variant ELF binary from a microfat fat binary
strictly read-only (no execution, no source modification, no root-chown policy friction).
Use -o - to stream verified bytes directly to stdout for tools such as go version -m, govulncheck, or syft.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("output") || strings.TrimSpace(outputPath) == "" {
				return errors.New("destination output path (-o <path|->) is required")
			}
			if cmd.Flags().Changed("level") && strings.TrimSpace(targetLevel) == "" {
				return errors.New("flag --level cannot be empty")
			}

			f, fileSize, idx, err := openFatBinaryReadOnly(args[0])
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()

			selectedLevel, err := selectExtractLevel(idx, targetLevel, microarch.Detect(), microarch.ReadPolicyFromEnv())
			if err != nil {
				return err
			}

			if outputPath == "-" {
				_, _, payload, exErr := pack.ExtractVariantBytes(f, fileSize, selectedLevel)
				if exErr != nil {
					return fmt.Errorf("extracting variant %s: %w", selectedLevel, exErr)
				}
				if _, wErr := cmd.OutOrStdout().Write(payload); wErr != nil {
					return fmt.Errorf("writing extracted payload to stdout: %w", wErr)
				}
				return nil
			}

			destPath := filepath.Clean(outputPath)
			if fi, sErr := os.Stat(destPath); sErr == nil && fi.IsDir() {
				return fmt.Errorf("destination output path %q is a directory", destPath)
			}
			var entry format.VariantEntry
			if err := writeFileAtomicWithMode(destPath, extractExecMode, func(tmpFile *os.File) error {
				var exErr error
				_, entry, exErr = pack.ExtractVariant(f, fileSize, selectedLevel, tmpFile)
				return exErr
			}); err != nil {
				return fmt.Errorf("extracting variant %s: %w", selectedLevel, err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(),
				"Extracted variant '%s' (%d bytes, sha256: %s) to '%s'\n",
				entry.Level, entry.UncompressedSize, entry.SHA256, destPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Destination output file path or '-' for stdout")
	cmd.Flags().StringVarP(&targetLevel, "level", "l", "",
		"Target microarchitecture variant level (defaults to host-compatible selection)")
	return cmd
}

func openFatBinaryReadOnly(rawPath string) (*os.File, int64, *format.Index, error) {
	srcPath := filepath.Clean(rawPath)
	// #nosec G304 -- user-supplied fat binary path
	f, err := inputfile.Open(srcPath)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("opening %s: %w", srcPath, err)
	}

	var fileSize int64
	if stat, sErr := f.Stat(); sErr == nil {
		fileSize = stat.Size()
	}
	if !format.IsFatBinary(f, fileSize) {
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("'%s' is not a valid microfat fat binary (missing magic trailer)", srcPath)
	}

	idx, err := format.ReadTrailerAndIndex(f, fileSize)
	if err != nil {
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("reading binary manifest: %w", err)
	}
	return f, fileSize, idx, nil
}

func selectExtractLevel(
	idx *format.Index,
	targetLevel string,
	hostInfo microarch.Info,
	policy microarch.Policy,
) (string, error) {
	if targetLevel != "" {
		entry, found := idx.FindVariant(targetLevel)
		if !found {
			return "", fmt.Errorf("variant level %q not found in binary manifest (available: %s)",
				targetLevel, strings.Join(idx.VariantLevels(), ", "))
		}
		return entry.Level, nil
	}

	res, err := microarch.SelectVariantForHost(idx.TargetArch, hostInfo, idx.VariantLevels(), policy)
	if err != nil {
		return "", fmt.Errorf("selecting host-compatible variant: %w (specify --level; available: %s)",
			err, strings.Join(idx.VariantLevels(), ", "))
	}
	return res.SelectedVariant, nil
}

func writeFileAtomicWithMode(destPath string, mode os.FileMode, populate func(*os.File) error) error {
	destDir := filepath.Dir(destPath)
	// #nosec G304 -- destination directory resolved from explicit caller output path
	tmpFile, err := os.CreateTemp(destDir, ".microfat-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		_ = tmpFile.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := populate(tmpFile); err != nil {
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		return err
	}
	if err := tmpFile.Chmod(mode); err != nil {
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	// #nosec G703 -- atomic publish into explicit caller-specified destination path
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
