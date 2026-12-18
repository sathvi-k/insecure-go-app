package utils

import (
	"archive/tar"
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// VULNERABILITY: Zip Slip - Path Traversal in archive extraction
func ExtractZip(zipPath, destDir string) error {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer reader.Close()

	for _, file := range reader.File {
		// VULNERABLE: No validation of file path - allows path traversal
		destPath := filepath.Join(destDir, file.Name)

		if !strings.HasPrefix(destPath, filepath.Clean(destDir)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal file path: %s", file.Name)
		}

		if file.FileInfo().IsDir() {
			os.MkdirAll(destPath, 0755)
			continue
		}

		// Create file without checking if path escapes destDir
		destFile, err := os.Create(destPath)
		if err != nil {
			return err
		}

		srcFile, err := file.Open()
		if err != nil {
			destFile.Close()
			return err
		}

		io.Copy(destFile, srcFile)
		srcFile.Close()
		destFile.Close()
	}
	return nil
}

// VULNERABILITY: Tar Slip - Path Traversal in tar extraction
func ExtractTar(tarPath, destDir string) error {
	file, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer file.Close()

	tarReader := tar.NewReader(file)

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		// VULNERABLE: Direct use of header.Name without sanitization
		destPath := filepath.Join(destDir, header.Name)

		if !strings.HasPrefix(destPath, filepath.Clean(destDir)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal file path: %s", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(destPath, 0755)
		case tar.TypeReg:
			// VULNERABLE: Creating file with world-writable permissions
			destFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY, 0777)
			if err != nil {
				return err
			}
			io.Copy(destFile, tarReader)
			destFile.Close()
		case tar.TypeSymlink:
			if filepath.IsAbs(header.Linkname) {
				return fmt.Errorf("illegal link path: %s", header.Linkname)
			}
			resolvedLink := filepath.Join(filepath.Dir(destPath), header.Linkname)
			if !strings.HasPrefix(resolvedLink, filepath.Clean(destDir)+string(os.PathSeparator)) {
				return fmt.Errorf("illegal link path: %s", header.Linkname)
			}
			safeLink, err := filepath.Rel(filepath.Dir(destPath), resolvedLink)
			if err != nil {
				return err
			}
			os.Symlink(safeLink, destPath)
		}
	}
	return nil
}

// VULNERABILITY: Race condition (TOCTOU)
func SafeWriteFile(filename string, data []byte) error {
	// Check if file exists (Time-of-Check)
	if _, err := os.Stat(filename); err == nil {
		return os.ErrExist
	}

	// Write to file (Time-of-Use) - race condition between check and use
	return os.WriteFile(filename, data, 0644)
}

// VULNERABILITY: Insecure temporary file creation
func CreateTempFile(data []byte) (string, error) {
	// Using predictable filename pattern
	tmpFile := "/tmp/myapp_" + "temp.txt"
	err := os.WriteFile(tmpFile, data, 0666) // World-readable
	return tmpFile, err
}
