// Copyright 2026 Contrast Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package installer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dlsite = "https://pkg.contrastsecurity.com/go-agent-release"

func Test_userAgent(t *testing.T) {
	t.Run("test user agent", func(t *testing.T) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("some data"))
		}))
		t.Cleanup(s.Close)
		response, err := makeRequest(http.MethodGet, s.URL)

		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}

		if !strings.Contains(response.Request.Header.Get("User-agent"), "contrast-go-installer") {
			t.Fatalf("expected constrast-go-install in user-agent header, got: %v", response.Request.Header.Get("User-agent"))
		}
	})
}

func Test_download(t *testing.T) {
	checksumHandler := func(b []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := sha256.New()
			if _, err := io.Copy(h, bytes.NewBuffer(b)); err != nil {
				t.Fatalf("unable to calculate checksum: %s", err)
			}
			hash := hex.EncodeToString(h.Sum(nil))
			w.Header().Set("X-Checksum-Sha256", hash)
		})
	}
	var tests = map[string]struct {
		handler     http.Handler
		headHandler http.Handler

		// if non-nil, is called to configure the server
		server func(*httptest.Server) *httptest.Server

		// if non-empty, expect an error containing the string
		expectErr string
	}{
		"simple": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("some data"))
			}),
			headHandler: checksumHandler([]byte("some data")),
		},
		"404": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(404)
			}),
			headHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(404)
			}),
			expectErr: `Version "v" does not exist. For a full list of versions, see`,
		},
		"500": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(500)
			}),
			headHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(500)
			}),
			expectErr: "server did not return 200",
		},
		"EOF from content-length mismatch": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "1000")
				w.WriteHeader(200)
				_, _ = w.Write([]byte("not 1000 bytes"))
			}),
			headHandler: checksumHandler([]byte("not 1000 bytes")),
			expectErr:   "couldn't download file",
		},
		"bad connection": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("some data"))
			}),
			server: func(s *httptest.Server) *httptest.Server {
				s.Close()
				return s
			},
			headHandler: checksumHandler([]byte("some data")),
			expectErr:   "there is a network communication issue",
		},
		"untrusted cert": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("some data"))
			}),
			server: func(s *httptest.Server) *httptest.Server {
				return httptest.NewTLSServer(s.Config.Handler)
			},
			headHandler: checksumHandler([]byte("some data")),
			expectErr:   "certificate",
		},
		"follows redirect": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.RequestURI, "redirect") {
					http.Redirect(w, r, "/redirect", http.StatusMovedPermanently)
					return
				}
				_, _ = w.Write([]byte("some data"))
			}),
			headHandler: checksumHandler([]byte("some data")),
		},
		"follows redirect to error": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.RequestURI, "redirect") {
					http.Redirect(w, r, "/redirect", http.StatusMovedPermanently)
					return
				}
				w.WriteHeader(404)
			}),
			headHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(404)
			}),
			expectErr: `Version "v" does not exist. For a full list of versions, see`,
		},
		"url is correctly formatted": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI == "/v/os-arch/contrast-go" {
					_, _ = w.Write([]byte("ok"))
					return
				}
				w.WriteHeader(404)
			}),
			headHandler: checksumHandler([]byte("ok")),
		},
		"lists available versions when given version is not available": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.RequestURI, "/v") {
					w.WriteHeader(404)
					return
				}
				_, _ = w.Write([]byte(`<html><body><a href="0.1.2/">0.1.2</a><a href="1.2.3/">1.2.3</a><a href="latest/">latest</a></body></html>`))
			}),
			headHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.RequestURI, "/v") {
					w.WriteHeader(404)
					return
				}
				checksumHandler([]byte(`<html><body><a href="0.1.2/">0.1.2</a><a href="1.2.3/">1.2.3</a><a href="latest/">latest</a></body></html>`)).ServeHTTP(w, r)
			}),
			expectErr: "\"v\" does not exist. Available versions include\n\tlatest, 1.2.3, 0.1.2",
		},
		"invalid checksum": {
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("some data"))
			}),
			headHandler: checksumHandler([]byte("different data")),
			expectErr:   "checksum mismatch, expected",
		},
	}

	handler := func(handler, headHandler http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead && headHandler != nil {
				headHandler.ServeHTTP(w, r)
				return
			}
			handler.ServeHTTP(w, r)
		})
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewServer(handler(test.handler, test.headHandler))
			if test.server != nil {
				s = test.server(s)
			}
			t.Cleanup(s.Close)
			id := installData{
				baseURL: s.URL,
				version: "v",
				os:      "os",
				arch:    "arch",
				dst:     filepath.Join(t.TempDir(), "contrast-go"),
			}
			_, err := id.download()
			switch {
			case (test.expectErr == "") != (err == nil):
				t.Fatalf("unexpected err: %v", err)

			case test.expectErr != "":
				if !strings.Contains(err.Error(), test.expectErr) {
					t.Fatalf(
						"error did not contain expected string %q:\n%v",
						test.expectErr, err,
					)
				}
				entries, readErr := os.ReadDir(filepath.Dir(id.dst))
				if readErr != nil {
					t.Fatalf("reading staging dir: %v", readErr)
				}
				if len(entries) != 0 {
					t.Fatalf("expected no leaked temp files, found %d", len(entries))
				}
			}
		})
	}
}

func Test_download_stagingDir(t *testing.T) {
	payload := []byte("some data")
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("X-Checksum-Sha256", wantHash)
			return
		}
		_, _ = w.Write(payload)
	}))
	t.Cleanup(s.Close)

	t.Run("stages temp file in destination directory", func(t *testing.T) {
		dstDir := filepath.Join(t.TempDir(), "nested", "bin")
		id := installData{
			baseURL: s.URL,
			version: "v",
			os:      "os",
			arch:    "arch",
			dst:     filepath.Join(dstDir, "contrast-go"),
		}
		tmp, err := id.download()
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if gotDir := filepath.Dir(tmp); gotDir != dstDir {
			t.Fatalf("expected temp file in %q, got %q", dstDir, gotDir)
		}
		if base := filepath.Base(tmp); !strings.HasPrefix(base, ".contrast-go-") {
			t.Fatalf("expected hidden temp file prefix .contrast-go-, got %q", base)
		}
	})

	t.Run("uncreatable destination directory", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		id := installData{
			baseURL: s.URL,
			version: "v",
			os:      "os",
			arch:    "arch",
			dst:     filepath.Join(blocker, "bin", "contrast-go"),
		}
		_, err := id.download()
		if err == nil || !strings.Contains(err.Error(), "installation directory issue") {
			t.Fatalf("expected installation directory issue error, got: %v", err)
		}
	})

	t.Run("does not create destination directory on HEAD failure", func(t *testing.T) {
		notFound := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(notFound.Close)

		dstDir := filepath.Join(t.TempDir(), "should-not-exist")
		id := installData{
			baseURL: notFound.URL,
			version: "v",
			os:      "os",
			arch:    "arch",
			dst:     filepath.Join(dstDir, "contrast-go"),
		}
		if _, err := id.download(); err == nil {
			t.Fatal("expected error for 404")
		}
		if _, err := os.Stat(dstDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q not to be created on HEAD failure, stat err: %v", dstDir, err)
		}
	})
}

func Test_install(t *testing.T) {
	unwriteableDir := t.TempDir()
	if err := os.Chmod(unwriteableDir, 0o555); err != nil {
		t.Fatal(err)
	}

	var tests = map[string]struct {
		tmpPresent bool

		// if the handler lets the file download, save it to this path in a tmp
		// dir; defaults to "contrast-go"
		dst string

		expectErr string

		expectNotExist bool

		skipAsRoot bool

		lookupFunc func() (string, error)
	}{
		"basic": {
			tmpPresent: true,
		},
		"missing dir": {
			tmpPresent: true,
			dst:        filepath.Join(t.TempDir(), "dir", "contrast-go"),
		},
		"missing": {
			tmpPresent:     false,
			expectErr:      "permission issue",
			expectNotExist: true,
		},
		"unwriteable dir": {
			tmpPresent:     true,
			dst:            filepath.Join(unwriteableDir, "contrast-go"),
			expectErr:      "rename",
			expectNotExist: true,
			skipAsRoot:     true,
		},
		"inaccessible": {
			tmpPresent:     true,
			expectErr:      "not found in $PATH",
			expectNotExist: false,
			lookupFunc: func() (string, error) {
				return "", fmt.Errorf("not found in path")
			},
		},
		"shadowed": {
			tmpPresent:     true,
			expectErr:      "shadowed in path",
			expectNotExist: false,
			lookupFunc: func() (string, error) {
				return "/made/up/directory", nil
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.skipAsRoot && os.Geteuid() == 0 {
				t.Skip("root bypasses directory write permissions")
			}
			tmp := t.TempDir() + "/tmpfile"
			id := installData{
				dst: test.dst,
			}
			if len(id.dst) == 0 {
				id.dst = t.TempDir() + "/contrast-go"
			}
			if test.tmpPresent {
				if err := os.WriteFile(tmp, []byte(t.Name()), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if test.lookupFunc == nil {
				test.lookupFunc = func() (string, error) {
					return id.dst, nil
				}
			}
			err := id.install(tmp, test.lookupFunc)
			switch {
			case (test.expectErr == "") != (err == nil):
				t.Fatalf("unexpected err: %v", err)

			case test.expectErr != "":
				if !strings.Contains(err.Error(), test.expectErr) {
					t.Fatalf(
						"error did not contain expected string %q:\n%v",
						test.expectErr, err,
					)
				}
			}
			fi, err := os.Stat(id.dst)
			if test.expectNotExist {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected file to not exist")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			if fi.Size() < 1 {
				t.Fatal("unexpected 0 length file")
			}

			if fi.Mode()&0100 == 0 {
				t.Fatalf("file with mode %v is not executable", fi.Mode())
			}
		})
	}
}

func Test_install_cleanupOnError(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, ".contrast-go-tmp")
	if err := os.WriteFile(tmp, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Make dst an existing non-empty directory so os.Rename fails.
	dst := filepath.Join(dir, "contrast-go")
	if err := os.MkdirAll(filepath.Join(dst, "child"), 0o755); err != nil {
		t.Fatal(err)
	}

	id := installData{dst: dst}
	err := id.install(tmp, func() (string, error) { return dst, nil })
	if err == nil {
		t.Fatal("expected rename error when dst is a non-empty directory")
	}
	if _, statErr := os.Stat(tmp); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected temp file %q to be removed on install failure, stat err: %v", tmp, statErr)
	}
}

func Test_install_chmodBeforeRename(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "contrast-go")
	if err := os.WriteFile(dst, []byte("existing"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Passing a nonexistent tmpFile should fail at os.Chmod before os.Rename
	// is attempted, leaving the existing destination binary untouched.
	id := installData{dst: dst}
	err := id.install(filepath.Join(dir, "does-not-exist"), func() (string, error) {
		return dst, nil
	})
	if err == nil || !strings.Contains(err.Error(), "permission issue") {
		t.Fatalf("expected permission issue error, got: %v", err)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "existing" {
		t.Fatalf("expected existing binary to remain untouched, got %q", got)
	}
}
