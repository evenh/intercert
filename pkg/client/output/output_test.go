package output

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestOutputs runs each registered type: a first write, a second write of the same certificate,
// a write of a new certificate, and a configuration with an unknown field. To cover a new type,
// add a row.
func TestOutputs(t *testing.T) {
	t.Parallel()
	tests := []outputCase{
		{
			typ: "pem",
			fields: func(dir string) map[string]any {
				return map[string]any{
					"cert": filepath.Join(dir, "a.crt"), "key": filepath.Join(dir, "k", "a.key"), "mode": "0640",
				}
			},
			env:   "INTERCERT_KEY_PATH=",
			files: []string{"a.crt", filepath.Join("k", "a.key")},
		},
		{
			typ:    "pem-bundle",
			fields: func(dir string) map[string]any { return map[string]any{"path": filepath.Join(dir, "a.pem")} },
			env:    "INTERCERT_BUNDLE_PATH=",
			files:  []string{"a.pem"},
		},
		{
			typ: "pkcs12",
			fields: func(dir string) map[string]any {
				pw := filepath.Join(dir, "pw")
				if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"path": filepath.Join(dir, "a.pfx"), "password_file": pw}
			},
			env:   "INTERCERT_PFX_PATH=",
			files: []string{"a.pfx"},
		},
		{
			typ:    "windows-store",
			fields: func(string) map[string]any { return map[string]any{"store": "My"} },
			env:    "INTERCERT_STORE=",
			skip:   "changes the certificate store of the machine",
		},
	}
	for _, typ := range types() {
		if !slices.ContainsFunc(tests, func(tt outputCase) bool { return tt.typ == typ }) {
			t.Errorf("type %s has no row in TestOutputs", typ)
		}
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			t.Parallel()
			testOutput(t, tt)
		})
	}
}

// outputCase is a row of TestOutputs.
type outputCase struct {
	typ    string
	fields func(dir string) map[string]any
	env    string // The prefix of one variable in env.
	files  []string
	skip   string
}

// testOutput writes three times with the output of tt and makes sure of the results.
func testOutput(t *testing.T, tt outputCase) {
	t.Helper()
	if !slices.Contains(types(), tt.typ) {
		t.Skip("not registered on " + runtime.GOOS)
	}
	if tt.skip != "" {
		t.Skip(tt.skip)
	}
	dir := t.TempDir()
	if _, err := New(tt.typ, map[string]any{"nme": "typo"}); err == nil || !strings.Contains(err.Error(), "nme") {
		t.Errorf("New with an unknown field = %v, want an error that names the field", err)
	}
	o, err := New(tt.typ, tt.fields(dir))
	if err != nil {
		t.Fatal(err)
	}
	first, second := testBundle(t), testBundle(t)
	for _, step := range []struct {
		name string
		b    Bundle
		want bool
	}{
		{"first write", first, true},
		{"same certificate", first, false},
		{"new certificate", second, true},
	} {
		changed, env, writeErr := o.Write(step.b)
		if writeErr != nil || changed != step.want {
			t.Fatalf("%s: Write = %v, %v, want %v", step.name, changed, writeErr, step.want)
		}
		if !slices.ContainsFunc(env, func(v string) bool { return strings.HasPrefix(v, tt.env) }) {
			t.Errorf("%s: env = %v, want %s", step.name, env, tt.env)
		}
	}
	want := os.FileMode(0o600)
	if tt.typ == "pem" {
		want = 0o640
	}
	for _, f := range tt.files {
		info, statErr := os.Stat(filepath.Join(dir, f))
		if statErr != nil {
			t.Fatal(statErr)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != want {
			t.Errorf("mode of %s = %v, want %v", f, info.Mode().Perm(), want)
		}
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, ".intercert-*")); len(leftovers) != 0 {
		t.Errorf("temporary files = %v", leftovers)
	}
}

// TestPEMWritesAPairThatDoesNotMatch makes sure that a key file of another certificate causes a
// new write.
func TestPEMWritesAPairThatDoesNotMatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	o, err := New("pem", map[string]any{"cert": filepath.Join(dir, "a.crt"), "key": filepath.Join(dir, "a.key")})
	if err != nil {
		t.Fatal(err)
	}
	b := testBundle(t)
	if _, _, err = o.Write(b); err != nil {
		t.Fatal(err)
	}
	other, err := testBundle(t).keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "a.key"), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, _, writeErr := o.Write(b); writeErr != nil || !changed {
		t.Fatalf("Write with a wrong key file = %v, %v, want a new write", changed, writeErr)
	}
}

func TestNewRejectsBadConfiguration(t *testing.T) {
	t.Parallel()
	tests := []struct {
		typ    string
		fields map[string]any
	}{
		{"unknown", nil},
		{"pem", map[string]any{"cert": "a.crt"}},
		{"pem", map[string]any{"cert": "a.pem", "key": "./sub/../a.pem"}},
		{"pem", map[string]any{"cert": "a.pem", "key": mustAbs(t, "a.pem")}}, // The absolute path of the same file.
		{"pem", map[string]any{"cert": "a.crt", "key": "a.key", "mode": "0999"}},
		{"pem", map[string]any{"cert": "a.crt", "key": "a.key", "mode": "0644"}},
		{"pem", map[string]any{"cert": "a.crt", "key": "a.key", "mode": 640}},
		{"pem-bundle", map[string]any{}},
		{"pkcs12", map[string]any{"path": "a.pfx", "password_file": "/does/not/exist"}},
	}
	for _, tt := range tests {
		if _, err := New(tt.typ, tt.fields); err == nil {
			t.Errorf("New(%s, %v) = nil error", tt.typ, tt.fields)
		}
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	full, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return full
}

// TestGroupNeedsMembership makes sure that an output refuses a group that the user is not a member
// of, and accepts the group of the user. Only root can set another group.
func TestGroupNeedsMembership(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("the user can set each group, or the system has no groups")
	}
	own, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Skipf("cannot find the group of the user: %v", err)
	}
	root, err := user.LookupGroupId("0")
	if err != nil || slices.Contains(mustGroups(t), 0) {
		t.Skip("the user is a member of group 0, or the system has no group 0")
	}
	fields := func(group string) map[string]any {
		return map[string]any{"cert": "a.crt", "key": "a.key", "mode": "0640", "group": group}
	}
	if _, err = New("pem", fields(own.Name)); err != nil {
		t.Errorf("New with the group of the user = %v", err)
	}
	if _, err = New("pem", fields(root.Name)); err == nil || !strings.Contains(err.Error(), "not a member") {
		t.Errorf("New with group %s = %v, want a not a member error", root.Name, err)
	}
}

func mustGroups(t *testing.T) []int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Skipf("cannot read the groups: %v", err)
	}
	return groups
}

// testBundle returns a P-384 leaf certificate for example.com with an intermediate CA.
func testBundle(t *testing.T) Bundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, DNSNames: []string{"example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return Bundle{Name: "example.com", Chain: []*x509.Certificate{leaf, ca}, Key: key}
}

// TestWriteRepairsFiles makes sure that a file with the right leaf but a wrong chain gets a new
// write, that a wrong mode is repaired without a change, and that a good file stays untouched.
func TestWriteRepairsFiles(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no unix file modes")
	}
	tests := []struct {
		typ    string
		fields func(dir string) map[string]any
		files  []string
	}{
		{"pem", func(dir string) map[string]any {
			return map[string]any{"cert": filepath.Join(dir, "a.crt"), "key": filepath.Join(dir, "a.key")}
		}, []string{"a.crt", "a.key"}},
		{"pem-bundle", func(dir string) map[string]any { return map[string]any{"path": filepath.Join(dir, "a.pem")} }, []string{"a.pem"}},
		{"pkcs12", func(dir string) map[string]any {
			pw := filepath.Join(dir, "pw")
			if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]any{"path": filepath.Join(dir, "a.pfx"), "password_file": pw}
		}, []string{"a.pfx"}},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			t.Parallel()
			checkRepairs(t, tt.typ, tt.files, tt.fields)
		})
	}
}

// checkRepairs runs the steps of TestWriteRepairsFiles for one output type.
func checkRepairs(t *testing.T, typ string, files []string, fields func(dir string) map[string]any) {
	t.Helper()
	dir := t.TempDir()
	o, err := New(typ, fields(dir))
	if err != nil {
		t.Fatal(err)
	}
	b := testBundle(t)
	write := func(step string, b Bundle, wantChanged bool) {
		t.Helper()
		if changed, _, writeErr := o.Write(b); writeErr != nil || changed != wantChanged {
			t.Fatalf("%s: Write = %v, %v, want changed=%v", step, changed, writeErr, wantChanged)
		}
	}
	leafOnly := b
	leafOnly.Chain = b.Chain[:1]
	write("leaf only", leafOnly, true)
	write("with the intermediate", b, true)

	mtimes := make(map[string]time.Time)
	for _, f := range files {
		path := filepath.Join(dir, f)
		if err = os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		mtimes[f] = modTime(t, path)
	}
	write("mode drift", b, false)
	for _, f := range files {
		info, statErr := os.Stat(filepath.Join(dir, f))
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode of %s = %v, want 0600", f, info.Mode().Perm())
		}
		if !info.ModTime().Equal(mtimes[f]) {
			t.Errorf("%s was written again", f)
		}
	}
}

func modTime(t *testing.T, path string) time.Time {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.ModTime()
}

// TestPKCS12LegacyChange makes sure that a change of the legacy setting writes the file again.
func TestPKCS12LegacyChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := testBundle(t)
	for _, step := range []struct {
		legacy bool
		want   bool
	}{{false, true}, {false, false}, {true, true}, {true, false}, {false, true}} {
		o, err := New("pkcs12", map[string]any{"path": filepath.Join(dir, "a.pfx"), "password_file": pw, "legacy": step.legacy})
		if err != nil {
			t.Fatal(err)
		}
		if changed, _, writeErr := o.Write(b); writeErr != nil || changed != step.want {
			t.Errorf("legacy=%v: Write = %v, %v, want changed=%v", step.legacy, changed, writeErr, step.want)
		}
	}
}

func TestPEMRejectsAliasedParentDirectories(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	alias := filepath.Join(dir, "alias")
	cert := filepath.Join(dir, "new", "pair.pem")
	key := filepath.Join(alias, "new", "pair.pem")
	fields := map[string]any{"cert": cert, "key": key}
	out, newErr := New("pem", fields)
	if newErr != nil {
		t.Fatal(newErr)
	}
	if err := os.Symlink(dir, alias); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a directory symlink: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := New("pem", fields); err == nil {
		t.Error("the configuration accepts aliased paths")
	}
	if _, _, err := out.Write(testBundle(t)); err == nil {
		t.Error("the write accepts aliased paths")
	}
	if _, err := os.Stat(cert); !os.IsNotExist(err) {
		t.Errorf("the write created a file at the aliased path: %v", err)
	}
}

func TestPEMRejectsSameEntryAfterKeyWrite(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves parent components before it follows symlinks")
	}
	dir := t.TempDir()
	subdir := filepath.Join(dir, "real", "subdir")
	if err := os.MkdirAll(subdir, 0o750); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(subdir, alias); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a directory symlink: %v", err)
		}
		t.Fatal(err)
	}
	cert, key := alias+string(os.PathSeparator)+".."+string(os.PathSeparator)+"pair.pem", filepath.Join(dir, "real", "pair.pem")
	out, newErr := New("pem", map[string]any{"cert": cert, "key": key})
	if newErr != nil {
		t.Fatal(newErr)
	}
	b := testBundle(t)
	if _, _, err := out.Write(b); !errors.Is(err, errSamePEMPath) {
		t.Fatalf("write error = %v, want %v", err, errSamePEMPath)
	}
	got, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "BEGIN PRIVATE KEY") {
		t.Fatal("the certificate replaced the private key")
	}
}

func TestPEMRejectsCaseInsensitiveAlias(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "PROBE")); os.IsNotExist(err) {
		t.Skip("the file system is case sensitive")
	} else if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "PAIR.pem"), filepath.Join(dir, "pair.pem")
	out, newErr := New("pem", map[string]any{"cert": cert, "key": key})
	if newErr != nil {
		t.Fatal(newErr)
	}
	if _, _, err := out.Write(testBundle(t)); !errors.Is(err, errSamePEMPath) {
		t.Fatalf("write error = %v, want %v", err, errSamePEMPath)
	}
}
