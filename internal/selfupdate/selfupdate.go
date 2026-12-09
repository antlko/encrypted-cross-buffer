// Package selfupdate replaces the running ecb binary with a release from
// GitHub. The release's SHA256SUMS comes from the same release as the archive,
// so it detects corrupted or wrong downloads but is NOT a signature: it does
// not defend against a compromised GitHub account or release.
package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// Repo is the only repository ecb updates from.
	Repo       = "antlko/encrypted-cross-buffer"
	defaultAPI = "https://api.github.com"
	defaultWeb = "https://github.com"

	maxMeta    = 1 << 20  // release JSON and SHA256SUMS
	maxArchive = 64 << 20 // downloaded archive
	maxBinary  = 64 << 20 // extracted binary
)

var tagRe = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// Options are the user-facing choices of `ecb update`.
type Options struct {
	Check   bool   // only report
	Version string // install this exact tag (downgrade allowed)
	Force   bool   // allow a dev build to update to the latest release
}

// Updater holds everything injectable for tests. Production code uses New and
// has no way to point the downloader at another host.
type Updater struct {
	Version string // running version, "vX.Y.Z" or "dev"
	GOOS    string // default runtime.GOOS
	GOARCH  string // default runtime.GOARCH
	APIBase string // default https://api.github.com
	ExePath string // default: the running executable
	Client  *http.Client
	Out     io.Writer // default io.Discard
	// AllowedHost decides which hosts may be contacted (always over https).
	AllowedHost func(host string) bool

	MaxArchive int64
	MaxBinary  int64
}

// New returns an Updater for the running binary.
func New(version string, out io.Writer) *Updater {
	return &Updater{Version: version, Out: out}
}

func defaultAllowedHost(h string) bool {
	h = strings.ToLower(h)
	return h == "github.com" || h == "api.github.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

func (u *Updater) goos() string {
	if u.GOOS != "" {
		return u.GOOS
	}
	return runtime.GOOS
}

func (u *Updater) goarch() string {
	if u.GOARCH != "" {
		return u.GOARCH
	}
	return runtime.GOARCH
}

func (u *Updater) api() string {
	if u.APIBase != "" {
		return strings.TrimRight(u.APIBase, "/")
	}
	return defaultAPI
}

func (u *Updater) printf(f string, a ...any) {
	if u.Out != nil {
		fmt.Fprintf(u.Out, f, a...)
	}
}

func (u *Updater) checkURL(raw string) error {
	pu, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("bad URL: %w", err)
	}
	if pu.Scheme != "https" {
		return fmt.Errorf("refusing non-https URL (%s)", pu.Scheme)
	}
	allow := u.AllowedHost
	if allow == nil {
		allow = defaultAllowedHost
	}
	if !allow(pu.Hostname()) {
		return fmt.Errorf("refusing host %q: not a GitHub host", pu.Hostname())
	}
	return nil
}

func (u *Updater) client() *http.Client {
	var c http.Client
	if u.Client != nil {
		c = *u.Client
	} else {
		t := http.DefaultTransport.(*http.Transport).Clone() // honours HTTP(S)_PROXY / NO_PROXY
		t.DialContext = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
		t.TLSHandshakeTimeout = 15 * time.Second
		t.ResponseHeaderTimeout = 15 * time.Second
		c = http.Client{Transport: t, Timeout: 5 * time.Minute}
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if err := u.checkURL(req.URL.String()); err != nil {
			return fmt.Errorf("redirect rejected: %w", err)
		}
		return nil
	}
	return &c
}

// get opens an https URL on an allowed host; the caller closes the body.
func (u *Updater) get(ctx context.Context, raw string, accept string) (*http.Response, error) {
	if err := u.checkURL(raw); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ecb-update")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := u.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach GitHub (%s): %w", req.URL.Host, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			return nil, fmt.Errorf("GitHub answered %s for %s (unauthenticated API limit is 60 requests/hour: wait and retry)", resp.Status, req.URL.Host)
		}
		return nil, fmt.Errorf("GitHub answered %s for %s", resp.Status, req.URL.Path)
	}
	return resp, nil
}

func readCapped(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response larger than %d bytes", limit)
	}
	return b, nil
}

type release struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (u *Updater) fetchRelease(ctx context.Context, tag string) (*release, error) {
	endpoint := u.api() + "/repos/" + Repo + "/releases/latest"
	if tag != "" {
		endpoint = u.api() + "/repos/" + Repo + "/releases/tags/" + tag
	}
	resp, err := u.get(ctx, endpoint, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := readCapped(resp.Body, maxMeta)
	if err != nil {
		return nil, fmt.Errorf("release info: %w", err)
	}
	var r release
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("release info: %w", err)
	}
	if !tagRe.MatchString(r.TagName) {
		return nil, fmt.Errorf("unexpected release tag %q (want vX.Y.Z)", r.TagName)
	}
	if tag != "" && r.TagName != tag {
		return nil, fmt.Errorf("asked for %s but GitHub returned %s", tag, r.TagName)
	}
	return &r, nil
}

func (r *release) assetURL(name string) (string, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL, true
		}
	}
	return "", false
}

func parseSemver(v string) (n [3]int, ok bool) {
	if !tagRe.MatchString(v) {
		return n, false
	}
	for i, p := range strings.Split(v[1:], ".") {
		x, err := strconv.Atoi(p)
		if err != nil {
			return n, false
		}
		n[i] = x
	}
	return n, true
}

// cmp returns -1, 0, 1 comparing a with b (both valid tags).
func cmp(a, b [3]int) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

// Run performs `ecb update`.
func (u *Updater) Run(ctx context.Context, o Options) error {
	cur := u.Version
	// Any running version that is not a release tag (plain "dev" from a source
	// build, or "dev-<sha>" from a CI non-tag build) has nothing to compare with.
	if !tagRe.MatchString(cur) && o.Version == "" && !o.Force {
		return fmt.Errorf("this ecb was built from source (version %q), so it has no release to compare with.\n"+
			"Update it with: git pull && make build  (then install bin/ecb again),\n"+
			"or install a release explicitly with: ecb update --version vX.Y.Z  (or --force for the latest)", cur)
	}
	if o.Version != "" && !tagRe.MatchString(o.Version) {
		return fmt.Errorf("bad --version %q (want vX.Y.Z, for example v1.0.0)", o.Version)
	}
	rel, err := u.fetchRelease(ctx, o.Version)
	if err != nil {
		return err
	}
	tag := rel.TagName
	curN, curOK := parseSemver(cur)
	tagN, _ := parseSemver(tag)
	if curOK {
		c := cmp(tagN, curN)
		switch {
		case c == 0:
			u.printf("up to date (%s)\n", cur)
			return nil
		case c < 0 && o.Version == "":
			u.printf("up to date (%s; latest release is %s)\n", cur, tag)
			return nil
		}
	}
	goos, goarch := u.goos(), u.goarch()
	ext, bin := ".tar.gz", "ecb"
	if goos == "windows" {
		ext, bin = ".zip", "ecb.exe"
	}
	dir := fmt.Sprintf("ecb_%s_%s_%s", tag, goos, goarch)
	archiveName := dir + ext
	archiveURL, ok := rel.assetURL(archiveName)
	if !ok {
		return fmt.Errorf("release %s has no build for %s/%s (looked for %s)", tag, goos, goarch, archiveName)
	}
	sumsURL, ok := rel.assetURL("SHA256SUMS")
	if !ok {
		return fmt.Errorf("release %s has no SHA256SUMS", tag)
	}
	if o.Check {
		u.printf("update available: %s -> %s\n", cur, tag)
		return nil
	}
	if curOK && cmp(tagN, curN) < 0 {
		u.printf("notice: %s is OLDER than the running %s (downgrade)\n", tag, cur)
	}
	exe, err := u.exePath()
	if err != nil {
		return err
	}
	exeDir := filepath.Dir(exe)
	if err := probeWritable(exeDir); err != nil {
		return writeErr(exe, exeDir, err)
	}
	u.printf("updating ecb %s -> %s (%s/%s)\ndownloading %s from github.com/%s, verifying SHA256, replacing %s\n",
		cur, tag, goos, goarch, archiveName, Repo, exe)

	sumsResp, err := u.get(ctx, sumsURL, "")
	if err != nil {
		return err
	}
	sums, err := readCapped(sumsResp.Body, maxMeta)
	sumsResp.Body.Close()
	if err != nil {
		return fmt.Errorf("SHA256SUMS: %w", err)
	}
	want, err := findSum(sums, archiveName)
	if err != nil {
		return err
	}

	work, err := os.MkdirTemp("", "ecb-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	archivePath := filepath.Join(work, "archive")
	if err := u.download(ctx, archiveURL, archivePath, want); err != nil {
		return err
	}

	newPath, err := u.extract(archivePath, goos, dir+"/"+bin, exeDir, ext)
	if err != nil {
		return err
	}
	defer os.Remove(newPath) // no-op after a successful rename
	if err := verifyVersion(ctx, newPath, tag); err != nil {
		return err
	}
	if err := replace(exe, newPath, goos); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return writeErr(exe, exeDir, err)
		}
		return fmt.Errorf("replace %s: %w", exe, err)
	}
	u.printf("updated ecb %s -> %s\n", cur, tag)
	u.printf("A running `ecb run` keeps using the old version until restarted: restart it\n" +
		"(macOS: launchctl kickstart -k gui/$(id -u)/<your label>; Linux: systemctl --user restart ecb.service;\n" +
		"Windows: end the task and start it again; or Ctrl-C and `ecb run`). Do this on every device.\n")
	return nil
}

func (u *Updater) exePath() (string, error) {
	p := u.ExePath
	if p == "" {
		var err error
		if p, err = os.Executable(); err != nil {
			return "", err
		}
	}
	return filepath.EvalSymlinks(p)
}

func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".ecb-probe-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

func writeErr(exe, dir string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("cannot write to %s (permission denied).\n"+
			"Run it with sudo:  sudo ecb update\n"+
			"or re-run the install block from the README, or install ecb in a folder you own", dir)
	}
	return fmt.Errorf("cannot write to %s: %w", dir, err)
}

func findSum(sums []byte, name string) (string, error) {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != name {
			continue
		}
		h := strings.ToLower(f[0])
		if b, err := hex.DecodeString(h); err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("SHA256SUMS: malformed checksum for %s", name)
		}
		return h, nil
	}
	return "", fmt.Errorf("SHA256SUMS has no entry for %s; refusing to install", name)
}

func (u *Updater) download(ctx context.Context, rawURL, dst, wantHex string) error {
	limit := u.MaxArchive
	if limit == 0 {
		limit = maxArchive
	}
	resp, err := u.get(ctx, rawURL, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength > limit {
		return fmt.Errorf("archive is %d bytes, larger than the %d byte limit", resp.ContentLength, limit)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n > limit {
		return fmt.Errorf("archive is larger than the %d byte limit; aborted", limit)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(wantHex)) != 1 {
		return errors.New("checksum mismatch: the download does not match SHA256SUMS; nothing was installed")
	}
	return nil
}

// extract copies exactly the entry named want out of the archive into a fresh
// temp file inside dir and returns its path. Names are only compared, never
// joined into a path.
func (u *Updater) extract(archivePath, goos, want, dir, ext string) (string, error) {
	limit := u.MaxBinary
	if limit == 0 {
		limit = maxBinary
	}
	suffix := ""
	if goos == "windows" {
		suffix = ".exe"
	}
	tmp, err := os.CreateTemp(dir, ".ecb-new-*"+suffix)
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		tmp.Close()
		if !ok {
			os.Remove(tmp.Name())
		}
	}()

	var src io.Reader
	var closeSrc func()
	found := false
	if ext == ".zip" {
		zf, err := os.Open(archivePath)
		if err != nil {
			return "", err
		}
		defer zf.Close()
		st, err := zf.Stat()
		if err != nil {
			return "", err
		}
		zr, err := zip.NewReader(zf, st.Size())
		if err != nil {
			return "", fmt.Errorf("archive: %w", err)
		}
		for _, e := range zr.File {
			if e.Name != want {
				continue
			}
			if !e.Mode().IsRegular() {
				return "", fmt.Errorf("archive entry %s is not a regular file", want)
			}
			if found {
				return "", fmt.Errorf("archive has %s twice", want)
			}
			rc, err := e.Open()
			if err != nil {
				return "", err
			}
			src, closeSrc, found = rc, func() { rc.Close() }, true
		}
	} else {
		af, err := os.Open(archivePath)
		if err != nil {
			return "", err
		}
		defer af.Close()
		gz, err := gzip.NewReader(af)
		if err != nil {
			return "", fmt.Errorf("archive: %w", err)
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", fmt.Errorf("archive: %w", err)
			}
			if h.Name != want {
				continue
			}
			if h.Typeflag != tar.TypeReg {
				return "", fmt.Errorf("archive entry %s is not a regular file", want)
			}
			src, found = tr, true
			break
		}
	}
	if closeSrc != nil {
		defer closeSrc()
	}
	if !found {
		return "", fmt.Errorf("archive does not contain %s", want)
	}
	n, err := io.Copy(tmp, io.LimitReader(src, limit+1))
	if err != nil {
		return "", fmt.Errorf("extract: %w", err)
	}
	if n > limit {
		return "", fmt.Errorf("extracted binary is larger than %d bytes; aborted", limit)
	}
	if n == 0 {
		return "", errors.New("extracted binary is empty")
	}
	if err := tmp.Chmod(0o755); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmp.Name(), nil
}

func verifyVersion(ctx context.Context, path, tag string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(cctx, path, "version").Output()
	if err != nil {
		return fmt.Errorf("the downloaded binary does not run (%v); nothing was installed", err)
	}
	if got := strings.TrimSpace(string(b)); got != "ecb "+tag {
		return fmt.Errorf("the downloaded binary reports %q, expected %q; nothing was installed", got, "ecb "+tag)
	}
	return nil
}

// replace puts newPath at exe. On Windows a running exe can be renamed but not
// overwritten, so the old one is moved to exe+".old" first.
func replace(exe, newPath, goos string) error {
	if goos != "windows" {
		return os.Rename(newPath, exe)
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := os.Rename(newPath, exe); err != nil {
		_ = os.Rename(old, exe)
		return err
	}
	_ = os.Remove(old) // fails while the old exe runs; CleanupOld retries later
	return nil
}

// CleanupOld removes a leftover "<exe>.old" from a previous Windows update.
func CleanupOld() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	_ = os.Remove(exe + ".old")
}
