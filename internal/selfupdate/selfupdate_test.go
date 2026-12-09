package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const goos, goarch = "linux", "amd64"

func script(tag string) []byte { return []byte("#!/bin/sh\necho ecb " + tag + "\n") }

type ent struct {
	name string
	body []byte
	typ  byte // tar type; 0 = regular
	link string
}

func mkTarGz(t *testing.T, ents []ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o755, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write(e.body)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func mkZip(t *testing.T, ents []ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range ents {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(0o755)
		if e.typ == tar.TypeSymlink {
			h.SetMode(0o777 | os.ModeSymlink)
			e.body = []byte(e.link)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(e.body)
	}
	zw.Close()
	return buf.Bytes()
}

type fixture struct {
	t        *testing.T
	srv      *httptest.Server
	u        *Updater
	exe      string
	old      []byte
	tag      string
	archive  []byte
	sums     string // override; "" = computed
	hits     map[string]int
	extraURL string // asset url override
	latest   string
}

func newFixture(t *testing.T, tag string, archive []byte) *fixture {
	t.Helper()
	f := &fixture{t: t, tag: tag, archive: archive, hits: map[string]int{}, latest: tag}
	name := fmt.Sprintf("ecb_%s_%s_%s.tar.gz", tag, goos, goarch)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits[r.URL.Path]++
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"), strings.Contains(r.URL.Path, "/releases/tags/"):
			au := f.srv.URL + "/dl/" + name
			if f.extraURL != "" {
				au = f.extraURL
			}
			tg := f.latest
			if strings.Contains(r.URL.Path, "/releases/tags/") {
				tg = filepath.Base(r.URL.Path)
			}
			fmt.Fprintf(w, `{"tag_name":%q,"assets":[{"name":%q,"browser_download_url":%q},{"name":"SHA256SUMS","browser_download_url":%q}]}`,
				tg, fmt.Sprintf("ecb_%s_%s_%s.tar.gz", tg, goos, goarch), au, f.srv.URL+"/dl/SHA256SUMS")
		case r.URL.Path == "/dl/SHA256SUMS":
			s := f.sums
			if s == "" {
				h := sha256.Sum256(f.archive)
				s = hex.EncodeToString(h[:]) + "  " + name + "\n"
			}
			w.Write([]byte(s))
		case r.URL.Path == "/dl/"+name:
			w.Write(f.archive)
		case r.URL.Path == "/redir":
			http.Redirect(w, r, "http://evil.example/x", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	dir := t.TempDir()
	f.exe = filepath.Join(dir, "ecb")
	f.old = []byte("OLD-BINARY")
	if err := os.WriteFile(f.exe, f.old, 0o755); err != nil {
		t.Fatal(err)
	}
	f.u = &Updater{
		Version: "v1.0.0", GOOS: goos, GOARCH: goarch, APIBase: f.srv.URL, ExePath: f.exe,
		Client: f.srv.Client(), Out: &bytes.Buffer{},
		AllowedHost: func(string) bool { return true },
	}
	return f
}

func goodArchive(t *testing.T, tag string) []byte {
	return mkTarGz(t, []ent{
		{name: "ecb_" + tag + "_linux_amd64/README", body: []byte("x")},
		{name: "ecb_" + tag + "_linux_amd64/ecb", body: script(tag)},
	})
}

func (f *fixture) out() string { return f.u.Out.(*bytes.Buffer).String() }

func (f *fixture) assertOldIntact() {
	f.t.Helper()
	b, err := os.ReadFile(f.exe)
	if err != nil || !bytes.Equal(b, f.old) {
		f.t.Fatalf("installed binary changed: %q %v", b, err)
	}
	ents, _ := os.ReadDir(filepath.Dir(f.exe))
	if len(ents) != 1 {
		f.t.Fatalf("leftover files in install dir: %v", ents)
	}
}

func skipWin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary")
	}
}

func TestHappyPath(t *testing.T) {
	skipWin(t)
	f := newFixture(t, "v1.2.0", nil)
	f.archive = goodArchive(t, "v1.2.0")
	if err := f.u.Run(context.Background(), Options{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.exe)
	if !bytes.Equal(b, script("v1.2.0")) {
		t.Fatalf("not replaced: %q", b)
	}
	st, _ := os.Stat(f.exe)
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("perm %v", st.Mode())
	}
	ents, _ := os.ReadDir(filepath.Dir(f.exe))
	if len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
	if !strings.Contains(f.out(), "updated ecb v1.0.0 -> v1.2.0") || !strings.Contains(f.out(), "restart") {
		t.Fatalf("output: %s", f.out())
	}
}

func TestWindowsZipReplacesViaOldFile(t *testing.T) {
	skipWin(t)
	tag := "v1.2.0"
	f := newFixture(t, tag, nil)
	f.u.GOOS = "windows"
	zipName := "ecb_" + tag + "_windows_amd64.zip"
	f.archive = mkZip(t, []ent{{name: "ecb_" + tag + "_windows_amd64/ecb.exe", body: script(tag)}})
	// serve the zip under the windows names
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			fmt.Fprintf(w, `{"tag_name":%q,"assets":[{"name":%q,"browser_download_url":%q},{"name":"SHA256SUMS","browser_download_url":%q}]}`,
				tag, zipName, f.srv.URL+"/dl/z", f.srv.URL+"/dl/S")
		case r.URL.Path == "/dl/S":
			h := sha256.Sum256(f.archive)
			fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(h[:]), zipName)
		case r.URL.Path == "/dl/z":
			w.Write(f.archive)
		}
	})
	if err := f.u.Run(context.Background(), Options{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.exe)
	if !bytes.Equal(b, script(tag)) {
		t.Fatalf("not replaced: %q", b)
	}
	if _, err := os.Stat(f.exe + ".old"); err == nil {
		t.Fatal(".old not removed")
	}
}

func TestChecksumMismatch(t *testing.T) {
	skipWin(t)
	f := newFixture(t, "v1.2.0", nil)
	f.archive = goodArchive(t, "v1.2.0")
	f.sums = strings.Repeat("0", 64) + "  ecb_v1.2.0_linux_amd64.tar.gz\n"
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}

func TestMissingSumsLine(t *testing.T) {
	f := newFixture(t, "v1.2.0", nil)
	f.archive = goodArchive(t, "v1.2.0")
	h := sha256.Sum256(f.archive)
	f.sums = hex.EncodeToString(h[:]) + "  some_other_file.tar.gz\n"
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}

func TestOversizeArchive(t *testing.T) {
	f := newFixture(t, "v1.2.0", nil)
	f.archive = goodArchive(t, "v1.2.0")
	f.u.MaxArchive = int64(len(f.archive)) - 1
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}

func TestOversizeArchiveStreamedWithoutContentLength(t *testing.T) {
	f := newFixture(t, "v1.2.0", nil)
	f.archive = goodArchive(t, "v1.2.0")
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dl/x" {
			w.(http.Flusher).Flush() // chunked: no Content-Length
			w.Write(make([]byte, 4096))
			return
		}
		http.NotFound(w, r)
	})
	f.u.MaxArchive = 100
	err := f.u.download(context.Background(), f.srv.URL+"/dl/x", filepath.Join(t.TempDir(), "a"), strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
}

func TestOversizeExtractedBinary(t *testing.T) {
	f := newFixture(t, "v1.2.0", nil)
	f.archive = goodArchive(t, "v1.2.0")
	f.u.MaxBinary = 10
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}

func TestHostileArchiveEntries(t *testing.T) {
	skipWin(t)
	tag := "v1.2.0"
	top := "ecb_" + tag + "_linux_amd64/"
	outside := filepath.Join(t.TempDir(), "evil")
	f := newFixture(t, tag, mkTarGz(t, []ent{
		{name: "../evil", body: []byte("pwn")},
		{name: outside, body: []byte("pwn")},
		{name: top + "../../evil", body: []byte("pwn")},
		{name: top + "link", typ: tar.TypeSymlink, link: "/etc/passwd"},
		{name: top + "extra", body: []byte("extra")},
		{name: top + "ecb", body: script(tag)},
	}))
	if err := f.u.Run(context.Background(), Options{}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(f.exe)
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "ecb" {
		t.Fatalf("unexpected files: %v", ents)
	}
	for _, p := range []string{filepath.Join(dir, "..", "evil"), outside} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
	b, _ := os.ReadFile(f.exe)
	if !bytes.Equal(b, script(tag)) {
		t.Fatal("wrong content installed")
	}
}

func TestExpectedEntryIsSymlinkOrHardlinkRejected(t *testing.T) {
	tag := "v1.2.0"
	for _, typ := range []byte{tar.TypeSymlink, tar.TypeLink} {
		f := newFixture(t, tag, mkTarGz(t, []ent{{name: "ecb_" + tag + "_linux_amd64/ecb", typ: typ, link: "/bin/sh"}}))
		err := f.u.Run(context.Background(), Options{})
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("typ %c: err = %v", typ, err)
		}
		f.assertOldIntact()
	}
}

func TestZipEntryFilter(t *testing.T) {
	tag := "v1.2.0"
	top := "ecb_" + tag + "_windows_amd64/"
	dir := t.TempDir()
	u := &Updater{}
	arc := func(b []byte) string {
		p := filepath.Join(t.TempDir(), "a.zip")
		os.WriteFile(p, b, 0o600)
		return p
	}
	// symlink entry with the expected name
	_, err := u.extract(arc(mkZip(t, []ent{{name: top + "ecb.exe", typ: tar.TypeSymlink, link: "x"}})), "windows", top+"ecb.exe", dir, ".zip")
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v", err)
	}
	// only traversal / lookalike names
	_, err = u.extract(arc(mkZip(t, []ent{{name: "../ecb.exe", body: []byte("x")}, {name: top + "x/ecb.exe", body: []byte("x")}})), "windows", top+"ecb.exe", dir, ".zip")
	if err == nil || !strings.Contains(err.Error(), "does not contain") {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("leftovers %v", ents)
	}
}

func TestBadTagRejected(t *testing.T) {
	for _, tag := range []string{"v1.0", "1.0.0", "v1.0.0-rc1", "v1.0.0/../x", "latest", ""} {
		f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
		f.latest = tag
		err := f.u.Run(context.Background(), Options{})
		if err == nil || !strings.Contains(err.Error(), "unexpected release tag") {
			t.Fatalf("tag %q: err = %v", tag, err)
		}
		f.assertOldIntact()
	}
	f := newFixture(t, "v1.2.0", nil)
	if err := f.u.Run(context.Background(), Options{Version: "v1.2"}); err == nil || !strings.Contains(err.Error(), "bad --version") {
		t.Fatalf("err = %v", err)
	}
}

func TestNonHTTPSAssetRejected(t *testing.T) {
	f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
	pu, _ := url.Parse(f.srv.URL)
	f.extraURL = "http://" + pu.Host + "/dl/ecb_v1.2.0_linux_amd64.tar.gz"
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}

func TestDefaultHostAllowList(t *testing.T) {
	u := &Updater{}
	for raw, ok := range map[string]bool{
		"https://github.com/x":                    true,
		"https://api.github.com/x":                true,
		"https://objects.githubusercontent.com/x": true,
		"http://github.com/x":                     false,
		"https://evil.example/x":                  false,
		"https://github.com.evil.example/x":       false,
		"https://evilgithubusercontent.com/x":     false,
		"https://github.com@evil.example/x":       false,
	} {
		if err := u.checkURL(raw); (err == nil) != ok {
			t.Errorf("%s: err = %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestRedirectToOtherHostRejected(t *testing.T) {
	f := newFixture(t, "v1.2.0", nil)
	// allow only the test server's host; /redir sends the client to http://evil.example
	pu, _ := url.Parse(f.srv.URL)
	f.u.AllowedHost = func(h string) bool { return h == pu.Hostname() }
	_, err := f.u.get(context.Background(), f.srv.URL+"/redir", "")
	if err == nil || !strings.Contains(err.Error(), "redirect rejected") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpToDateNoDownload(t *testing.T) {
	f := newFixture(t, "v1.0.0", goodArchive(t, "v1.0.0"))
	if err := f.u.Run(context.Background(), Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out(), "up to date") {
		t.Fatalf("out: %s", f.out())
	}
	for p := range f.hits {
		if strings.HasPrefix(p, "/dl/") {
			t.Fatalf("downloaded %s", p)
		}
	}
	f.assertOldIntact()
}

func TestDevBuildRefused(t *testing.T) {
	// "dev" is a source build, "dev-abc1234" is a CI non-tag build; neither is a release.
	for _, ver := range []string{"dev", "dev-abc1234", ""} {
		t.Run(ver, func(t *testing.T) {
			f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
			f.u.Version = ver
			err := f.u.Run(context.Background(), Options{})
			if err == nil || !strings.Contains(err.Error(), "built from source") {
				t.Fatalf("err = %v", err)
			}
			if len(f.hits) != 0 {
				t.Fatalf("network used: %v", f.hits)
			}
			f.assertOldIntact()
		})
	}
}

func TestDevBuildWithVersionAllowed(t *testing.T) {
	skipWin(t)
	f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
	f.u.Version = "dev"
	if err := f.u.Run(context.Background(), Options{Version: "v1.2.0"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.exe)
	if !bytes.Equal(b, script("v1.2.0")) {
		t.Fatal("not installed")
	}
}

func TestDowngradeNotice(t *testing.T) {
	skipWin(t)
	f := newFixture(t, "v0.9.0", goodArchive(t, "v0.9.0"))
	if err := f.u.Run(context.Background(), Options{Version: "v0.9.0"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out(), "downgrade") {
		t.Fatalf("out: %s", f.out())
	}
}

func TestWrongVersionFromNewBinary(t *testing.T) {
	skipWin(t)
	tag := "v1.2.0"
	f := newFixture(t, tag, mkTarGz(t, []ent{{name: "ecb_" + tag + "_linux_amd64/ecb", body: script("v9.9.9")}}))
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "reports") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}

func TestNonRunnableNewBinary(t *testing.T) {
	skipWin(t)
	tag := "v1.2.0"
	f := newFixture(t, tag, mkTarGz(t, []ent{{name: "ecb_" + tag + "_linux_amd64/ecb", body: []byte("not an executable")}}))
	if err := f.u.Run(context.Background(), Options{}); err == nil {
		t.Fatal("want error")
	}
	f.assertOldIntact()
}

func TestUnwritableDir(t *testing.T) {
	skipWin(t)
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
	dir := filepath.Dir(f.exe)
	os.Chmod(dir, 0o555)
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "sudo ecb update") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(f.exe); !bytes.Equal(b, f.old) {
		t.Fatal("binary changed")
	}
	if f.hits["/dl/SHA256SUMS"] != 0 {
		t.Fatal("downloaded before the writability check")
	}
}

func TestCheckDoesNotWrite(t *testing.T) {
	f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
	if err := f.u.Run(context.Background(), Options{Check: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out(), "update available: v1.0.0 -> v1.2.0") {
		t.Fatalf("out: %s", f.out())
	}
	for p := range f.hits {
		if strings.HasPrefix(p, "/dl/") {
			t.Fatalf("downloaded %s", p)
		}
	}
	f.assertOldIntact()
}

func TestUnsupportedPlatform(t *testing.T) {
	f := newFixture(t, "v1.2.0", goodArchive(t, "v1.2.0"))
	f.u.GOOS, f.u.GOARCH = "plan9", "mips"
	err := f.u.Run(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "plan9/mips") {
		t.Fatalf("err = %v", err)
	}
}

func TestUnreachableNetwork(t *testing.T) {
	f := newFixture(t, "v1.2.0", nil)
	f.srv.Close()
	err := f.u.Run(context.Background(), Options{Check: true})
	if err == nil || !strings.Contains(err.Error(), "cannot reach GitHub") {
		t.Fatalf("err = %v", err)
	}
	f.assertOldIntact()
}
