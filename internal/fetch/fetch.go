package fetch

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	MaxDownloadBytes = 5 * 1024 * 1024
	MaxFiles         = 500
	FetchTimeout     = 10 * time.Second
)

var allowedHosts = map[string]bool{
	"github.com":                true,
	"codeload.github.com":       true,
	"raw.githubusercontent.com": true,
}

// ValidateURL enforces HTTPS, allowlisted hosts, and blocks IP literals / private ranges.
func ValidateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("disallowed scheme %q: only https is allowed", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, errors.New("missing host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil, fmt.Errorf("IP literal %q is not allowed", host)
	}
	if !allowedHosts[host] {
		return nil, fmt.Errorf("host %q is not in allowlist", host)
	}
	return u, nil
}

func newSafeClient() *http.Client {
	return &http.Client{
		Timeout: FetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if _, err := ValidateURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
}

// FetchToDir downloads a GitHub repo, tree/<ref>/<subdir>, or raw file URL into destDir.
func FetchToDir(rawURL, destDir string) error {
	u, err := ValidateURL(rawURL)
	if err != nil {
		return err
	}

	client := newSafeClient()

	if u.Hostname() == "raw.githubusercontent.com" {
		return fetchRawFile(client, u.String(), filepath.Base(u.Path), destDir)
	}

	// Parse GitHub repo or tree/<ref>/<subdir> URL.
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return fmt.Errorf("invalid github url path: %s", u.Path)
	}
	owner, repo := parts[0], strings.TrimSuffix(parts[1], ".git")
	ref := "HEAD"
	subdir := ""
	if len(parts) >= 4 && parts[2] == "tree" {
		ref = parts[3]
		if len(parts) > 4 {
			subdir = strings.Join(parts[4:], "/")
		}
	} else if len(parts) >= 4 && parts[2] == "blob" {
		raw := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s",
			owner, repo, parts[3], strings.Join(parts[4:], "/"))
		return fetchRawFile(client, raw, filepath.Base(u.Path), destDir)
	}

	tarURL := fmt.Sprintf("https://codeload.github.com/%s/%s/tar.gz/%s", owner, repo, ref)
	req, err := http.NewRequest(http.MethodGet, tarURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, MaxDownloadBytes+1)
	gz, err := gzip.NewReader(limited)
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer gz.Close()

	return extractTar(gz, destDir, subdir)
}

func fetchRawFile(client *http.Client, rawURL, filename, destDir string) error {
	if filename == "" || filename == "." || filename == ".." {
		filename = "downloaded.txt"
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxDownloadBytes+1))
	if err != nil {
		return err
	}
	if len(data) > MaxDownloadBytes {
		return errors.New("download exceeds 5 MB limit")
	}
	return os.WriteFile(filepath.Join(destDir, filename), data, 0o600)
}

func extractTar(r io.Reader, destDir, subdir string) error {
	tr := tar.NewReader(r)
	fileCount := 0
	var totalBytes int64
	subdir = strings.Trim(filepath.ToSlash(subdir), "/")

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar read: %w", err)
		}

		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return fmt.Errorf("symlinks are not allowed in archive: %s", hdr.Name)
		}

		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(clean, "..") || strings.Contains(clean, "/../") {
			return fmt.Errorf("path traversal in archive: %s", hdr.Name)
		}

		// Strip top-level repo-ref/ prefix from codeload tarball.
		idx := strings.IndexByte(clean, '/')
		if idx < 0 {
			continue
		}
		rel := clean[idx+1:]
		if rel == "" {
			continue
		}

		if subdir != "" {
			if rel != subdir && !strings.HasPrefix(rel, subdir+"/") {
				continue
			}
			rel = strings.TrimPrefix(rel, subdir)
			rel = strings.TrimPrefix(rel, "/")
			if rel == "" {
				continue
			}
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		fileCount++
		if fileCount > MaxFiles {
			return fmt.Errorf("archive exceeds %d files limit", MaxFiles)
		}
		if hdr.Size > MaxDownloadBytes || totalBytes+hdr.Size > MaxDownloadBytes {
			return errors.New("extracted size exceeds 5 MB limit")
		}

		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		n, err := io.Copy(f, io.LimitReader(tr, MaxDownloadBytes-totalBytes+1))
		f.Close()
		if err != nil {
			return err
		}
		totalBytes += n
		if totalBytes > MaxDownloadBytes {
			return errors.New("extracted size exceeds 5 MB limit")
		}
	}
	return nil
}
