package fetch

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func TestValidateURL_SSRF(t *testing.T) {
	cases := []struct {
		url     string
		wantErr bool
	}{
		{"https://github.com/owner/repo", false},
		{"https://raw.githubusercontent.com/owner/repo/main/SKILL.md", false},
		{"http://github.com/owner/repo", true},
		{"https://127.0.0.1/secret", true},
		{"https://169.254.169.254/latest/meta-data", true},
		{"https://evil.example.com/payload.tar.gz", true},
	}
	for _, tc := range cases {
		_, err := ValidateURL(tc.url)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateURL(%q) err=%v, wantErr=%v", tc.url, err, tc.wantErr)
		}
	}
}

func TestExtractTar_Security(t *testing.T) {
	t.Run("rejects symlink", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: "repo-main/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		_ = tw.Close()
		if err := extractTar(&buf, t.TempDir(), ""); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink error, got %v", err)
		}
	})

	t.Run("rejects path traversal", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: "repo-main/../../evil", Typeflag: tar.TypeReg, Size: 2})
		_, _ = tw.Write([]byte("hi"))
		_ = tw.Close()
		if err := extractTar(&buf, t.TempDir(), ""); err == nil || !strings.Contains(err.Error(), "traversal") {
			t.Fatalf("expected traversal error, got %v", err)
		}
	})
}
