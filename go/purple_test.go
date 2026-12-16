package purple

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type vectors struct {
	Device struct {
		ProductID string `json:"product_id"`
		MachineID string `json:"machine_id"`
		Expected  string `json:"expected"`
	} `json:"device"`
	Signature signedVector `json:"signature"`
	Features  struct {
		signedVector
		Has    []string `json:"has"`
		HasNot []string `json:"has_not"`
	} `json:"features"`
	Usage struct {
		signedVector
		Limit    int64  `json:"limit"`
		Used     int64  `json:"used"`
		Left     int64  `json:"left"`
		ResetsAt string `json:"resets_at"`
	} `json:"usage"`
	Bundle struct {
		signedVector
		ID     string `json:"id"`
		Name   string `json:"name"`
		TierID string `json:"tier_id"`
		Tier   string `json:"tier"`
	} `json:"bundle"`
	Checkpoints struct {
		ProductID string `json:"productId"`
		Cases     []struct {
			Version string `json:"version"`
			Seed    string `json:"seed"`
			Name    string `json:"name"`
			Strict  bool   `json:"strict"`
		} `json:"cases"`
	} `json:"checkpoints"`
	VM struct {
		Cases []struct {
			Vendor     string `json:"vendor"`
			Product    string `json:"product"`
			Hypervisor bool   `json:"hypervisor"`
			VM         string `json:"vm"`
		} `json:"cases"`
	} `json:"vm"`
	Nonce struct {
		signedVector
		License        map[string]any `json:"license"`
		Nonce          string         `json:"nonce"`
		Feature        string         `json:"feature"`
		MissingFeature string         `json:"missing_feature"`
	} `json:"nonce"`
	Versions struct {
		Cases []struct {
			A      string `json:"a"`
			B      string `json:"b"`
			Result int    `json:"result"`
		} `json:"cases"`
	} `json:"versions"`
}

type signedVector struct {
	PublicKey       string `json:"public_key"`
	OtherPublicKey  string `json:"other_public_key"`
	Payload         string `json:"payload"`
	Signature       string `json:"signature"`
	TamperedPayload string `json:"tampered_payload"`
}

func testdata(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T) vectors {
	var v vectors
	if err := json.Unmarshal(testdata(t, "vectors.json"), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func savedState(v signedVector) string {
	return `{"v":1,"license_key":"K","instance_id":"inst-1","payload":"` + v.Payload + `","signature":"` + v.Signature + `","latest_seen":null,"beta":false,"beta_allowed":null}`
}

func at(s string) func() time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return func() time.Time { return t }
}

func mk(t *testing.T, product, key string, store Store, machine, when string) *Client {
	c, err := New(Options{ProductID: product, PublicKeys: []string{key}, AppVersion: "1.0.0", Store: store, MachineID: machine, Now: at(when), APIBase: "http://127.0.0.1:9", DisableHeartbeat: true, Proxy: "none"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func unhex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func TestVectors(t *testing.T) {
	v := load(t)
	if DeviceIDFor(v.Device.ProductID, v.Device.MachineID) != v.Device.Expected {
		t.Error("device id")
	}
	s := v.Signature
	if !VerifySignature(s.Payload, s.Signature, []string{s.PublicKey}) {
		t.Error("good signature")
	}
	if !VerifySignature(s.Payload, s.Signature, []string{s.OtherPublicKey, s.PublicKey}) {
		t.Error("any key")
	}
	if VerifySignature(s.TamperedPayload, s.Signature, []string{s.PublicKey}) {
		t.Error("tampered refused")
	}
	if VerifySignature(s.Payload, s.Signature, []string{s.OtherPublicKey}) {
		t.Error("wrong key refused")
	}
}

func TestChaChaPoly(t *testing.T) {
	key := unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex("070000004041424344454647")
	aad := unhex("50515253c0c1c2c3c4c5c6c7")
	ct := unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116" + "1ae10b594f09e26a7e902ecbd0600691")
	plain := chachaPolyOpen(key, nonce, ct, aad)
	if !strings.HasPrefix(string(plain), "Ladies and Gentlemen of the class of '99") {
		t.Errorf("RFC 8439 vector: %q", plain)
	}
	ct[0] ^= 1
	if chachaPolyOpen(key, nonce, ct, aad) != nil {
		t.Error("a changed byte is refused")
	}
}

func TestProtectedVector(t *testing.T) {
	var p struct {
		DeviceSecret string `json:"device_secret"`
		InstanceID   string `json:"instance_id"`
		Plaintext    string `json:"plaintext"`
		Sealed       struct {
			Nonce string `json:"nonce"`
			Data  string `json:"data"`
		} `json:"sealed"`
	}
	if err := json.Unmarshal(testdata(t, "protected.json"), &p); err != nil {
		t.Fatal(err)
	}
	if got, ok := OpenSealed(p.DeviceSecret, p.InstanceID, p.Sealed.Nonce, p.Sealed.Data); !ok || got != p.Plaintext {
		t.Error("protected vector opens")
	}
	if _, ok := OpenSealed(p.DeviceSecret, "another-instance", p.Sealed.Nonce, p.Sealed.Data); ok {
		t.Error("another instance can't open it")
	}
	if _, ok := OpenSealed(p.DeviceSecret, p.InstanceID, p.Sealed.Nonce, "AAAA"+p.Sealed.Data[4:]); ok {
		t.Error("a changed byte is refused")
	}
}

func TestFeatures(t *testing.T) {
	v := load(t)
	store := &MemoryStore{}
	_ = store.Write(savedState(v.Features.signedVector))
	c := mk(t, "prod_test", v.Features.PublicKey, store, "abc-123", "2026-12-05T00:00:00Z")
	if strings.Join(c.Features(), ",") != "export_pdf,team_sync" {
		t.Errorf("features listed: %v", c.Features())
	}
	for _, f := range v.Features.Has {
		if !c.HasFeature(f) {
			t.Error("has " + f)
		}
	}
	for _, f := range v.Features.HasNot {
		if c.HasFeature(f) {
			t.Error("not " + f)
		}
	}
	if mk(t, "prod_other", v.Features.PublicKey, store, "abc-123", "2026-12-05T00:00:00Z").HasFeature("export_pdf") {
		t.Error("no features when the license isn't valid")
	}
}

func TestCheckFeatureNeedsItsNonce(t *testing.T) {
	v := load(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := []string{v.Nonce.PublicKey, v.Features.PublicKey, base64.StdEncoding.EncodeToString(pub)}
	if decode(v.Nonce.Payload).str("nonce") != v.Nonce.Nonce {
		t.Fatal("vector nonce")
	}
	var bodies []map[string]any
	reply := func(w http.ResponseWriter, body map[string]any) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		b["path"] = r.URL.Path
		bodies = append(bodies, b)
		reply(w, b)
	}))
	defer srv.Close()
	client := func() *Client {
		store := &MemoryStore{}
		_ = store.Write(savedState(v.Features.signedVector))
		c, err := New(Options{ProductID: "prod_test", PublicKeys: keys, AppVersion: "1.0.0", Store: store, MachineID: "abc-123", Now: at("2026-12-05T00:00:00Z"), APIBase: srv.URL, DisableHeartbeat: true, DisableIntegrityCheck: true, DisableVMCheck: true, Proxy: "none"})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ctx := context.Background()
	reply = func(w http.ResponseWriter, b map[string]any) {
		lic := map[string]any{}
		for k, x := range v.Nonce.License {
			lic[k] = x
		}
		lic["nonce"] = b["nonce"]
		raw, _ := json.Marshal(lic)
		payload := base64.RawURLEncoding.EncodeToString(raw)
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(payload)))
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": true, "purple": map[string]string{"payload": payload, "signature": sig}})
	}
	c := client()
	if !c.CheckFeature(ctx, v.Nonce.Feature) {
		t.Error("a reply with its own nonce counts")
	}
	if c.CheckFeature(ctx, v.Nonce.MissingFeature) {
		t.Error("a feature the key doesn't have")
	}
	if bodies[0]["path"] != "/v1/licenses/validate" || bodies[0]["feature"] != v.Nonce.Feature || bodies[0]["count_launch"] != "false" || bodies[0]["nonce"] == bodies[1]["nonce"] {
		t.Errorf("request: %v", bodies[0])
	}
	reply = func(w http.ResponseWriter, b map[string]any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": true, "purple": map[string]string{"payload": v.Nonce.Payload, "signature": v.Nonce.Signature}})
	}
	if client().CheckFeature(ctx, v.Nonce.Feature) {
		t.Error("a reply with another nonce never counts")
	}
	reply = func(w http.ResponseWriter, b map[string]any) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"valid":false,"error":"Key not found.","error_code":"not_found"}`))
	}
	if client().CheckFeature(ctx, v.Nonce.Feature) {
		t.Error("a key that's gone")
	}
	reply = func(w http.ResponseWriter, b map[string]any) { w.WriteHeader(503) }
	if !client().CheckFeature(ctx, v.Nonce.Feature) {
		t.Error("offline, the saved reply decides")
	}
}

func TestVerify(t *testing.T) {
	v := load(t)
	var mu sync.Mutex
	var hits []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		hits = append(hits, b)
		mu.Unlock()
		w.WriteHeader(503)
	}))
	defer srv.Close()
	store := &MemoryStore{}
	_ = store.Write(savedState(v.Features.signedVector))
	now := at("2026-12-01T13:00:00Z")()
	c, err := New(Options{ProductID: "prod_test", PublicKeys: []string{v.Features.PublicKey}, AppVersion: "1.0.0", Store: store, MachineID: "abc-123", Now: func() time.Time { return now }, APIBase: srv.URL, DisableHeartbeat: true, DisableIntegrityCheck: true, DisableVMCheck: true, Proxy: "none"})
	if err != nil {
		t.Fatal(err)
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(hits) }
	if !c.Verify() || !c.Verify(v.Features.Has[0]) || c.Verify(v.Features.HasNot[0]) {
		t.Error("offline answers")
	}
	time.Sleep(50 * time.Millisecond)
	if count() != 0 {
		t.Error("a fresh reply needs no network")
	}
	now = at("2026-12-05T00:00:00Z")()
	if !c.Verify() {
		t.Error("still valid offline")
	}
	for i := 0; i < 100 && count() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	c.Verify()
	time.Sleep(50 * time.Millisecond)
	if count() != 1 || hits[0]["count_launch"] != "false" {
		t.Errorf("one quiet check: %v", hits)
	}
	var s map[string]any
	text, _ := store.Read()
	_ = json.Unmarshal([]byte(text), &s)
	s["payload"] = v.Signature.TamperedPayload
	raw, _ := json.Marshal(s)
	_ = store.Write(string(raw))
	if c.Verify() {
		t.Error("a changed saved reply fails at once")
	}
}

func TestCheckpoints(t *testing.T) {
	v := load(t)
	if len(v.Checkpoints.Cases) == 0 {
		t.Fatal("no checkpoint cases")
	}
	for _, k := range v.Checkpoints.Cases {
		if got := IsStrictCheckpoint(v.Checkpoints.ProductID, k.Version, k.Seed, k.Name); got != k.Strict {
			t.Errorf("%s %s [%s]: got %v", k.Version, k.Name, k.Seed, got)
		}
	}
	store := &MemoryStore{}
	_ = store.Write(savedState(v.Features.signedVector))
	c, err := New(Options{ProductID: "prod_test", PublicKeys: []string{v.Features.PublicKey}, AppVersion: "2.4.1", Store: store, MachineID: "abc-123", Now: at("2026-12-01T13:00:00Z"), APIBase: "http://127.0.0.1:9", DisableHeartbeat: true, DisableVMCheck: true, AntiDebug: true, Proxy: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Checkpoint("save") || !c.Checkpoint("render", v.Features.Has[0]) || c.Checkpoint("render", v.Features.HasNot[0]) || c.Checkpoint("") {
		t.Error("checkpoints")
	}
	if DebuggerAttached() {
		t.Error("no debugger is attached to the tests")
	}
	empty, _ := New(Options{ProductID: "prod_test", PublicKeys: []string{v.Features.PublicKey}, AppVersion: "2.4.1", Store: &MemoryStore{}, MachineID: "abc-123", APIBase: "http://127.0.0.1:9", DisableHeartbeat: true, Proxy: "none"})
	if empty.Checkpoint("save") {
		t.Error("no checkpoint passes without a license")
	}
}

func TestVMClassify(t *testing.T) {
	v := load(t)
	if len(v.VM.Cases) == 0 {
		t.Fatal("no vm cases")
	}
	for _, c := range v.VM.Cases {
		if got := VMClassify(c.Vendor, c.Product, c.Hypervisor); got != c.VM {
			t.Errorf("%q %q %v: got %q, want %q", c.Vendor, c.Product, c.Hypervisor, got, c.VM)
		}
	}
	if reasonFor("vm_limit", ReasonServer) != ReasonVMLimit {
		t.Error("vm_limit reason")
	}
}

func TestVersions(t *testing.T) {
	v := load(t)
	if len(v.Versions.Cases) == 0 {
		t.Fatal("no version cases")
	}
	for _, c := range v.Versions.Cases {
		if got := CompareVersions(c.A, c.B); got != c.Result {
			t.Errorf("%q vs %q: got %d, want %d", c.A, c.B, got, c.Result)
		}
	}
}

func TestInstalledVersionIsNeverOffered(t *testing.T) {
	latest := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"update_available":true,"channel":"stable","beta_allowed":false,"latest":{"version":%q,"channel":"stable","install":"in_app","file":null},"blocked":{"version":%q,"reason":"renew","message":"Renew to get it."}}`, latest, latest)
	}))
	defer srv.Close()
	c, err := New(Options{ProductID: "p", AppVersion: "1.0.0", PublicKeys: []string{load(t).Signature.PublicKey}, APIBase: srv.URL, Store: &MemoryStore{}, Proxy: "none", DisableHeartbeat: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version string
		offered bool
	}{{"1.0.0", false}, {"1.0", false}, {"v1.0.0", false}, {"0.9.9", false}, {"1.0.0-beta.1", false}, {"1.0.1", true}} {
		latest = tc.version
		u := c.CheckForUpdates(context.Background(), UpdateOptions{Platform: "linux", Arch: "x64"})
		if u.Available != tc.offered || (u.Update != nil) != tc.offered || (u.BlockedVersion != "") != tc.offered {
			t.Errorf("%s: available %v, update %v, blocked %q", tc.version, u.Available, u.Update, u.BlockedVersion)
		}
	}
}

func TestBundle(t *testing.T) {
	v := load(t)
	store := &MemoryStore{}
	_ = store.Write(savedState(v.Bundle.signedVector))
	c := mk(t, "prod_test", v.Bundle.PublicKey, store, "abc-123", "2026-12-05T00:00:00Z")
	if !c.Status().Valid {
		t.Fatalf("bundle key valid: %+v", c.Status())
	}
	b := c.Bundle()
	if b == nil || b.ID != v.Bundle.ID || b.Name != v.Bundle.Name || b.TierID != v.Bundle.TierID || b.Tier != v.Bundle.Tier {
		t.Errorf("bundle: %+v", b)
	}
	other := &MemoryStore{}
	_ = other.Write(savedState(v.Usage.signedVector))
	if b := mk(t, "prod_test", v.Usage.PublicKey, other, "abc-123", "2026-12-05T00:00:00Z").Bundle(); b != nil {
		t.Errorf("single-app key has a bundle: %+v", b)
	}
}

func TestUsage(t *testing.T) {
	v := load(t)
	store := &MemoryStore{}
	_ = store.Write(savedState(v.Usage.signedVector))
	c := mk(t, "prod_test", v.Usage.PublicKey, store, "abc-123", "2026-12-05T00:00:00Z")
	u := c.Usage()
	resets, _ := time.Parse(time.RFC3339, v.Usage.ResetsAt)
	if u.Limit == nil || *u.Limit != v.Usage.Limit || u.Used != v.Usage.Used || u.Left == nil || *u.Left != v.Usage.Left || u.ResetsAt == nil || !u.ResetsAt.Equal(resets) {
		t.Errorf("usage counts: %+v", u)
	}
	r, err := c.RecordUsage(context.Background(), 1)
	if err != nil || r.OK || r.ErrorCode != "unreachable" {
		t.Errorf("usage offline: %+v %v", r, err)
	}
	if _, err := c.RecordUsage(context.Background(), 0); err == nil {
		t.Error("usage amount checked")
	}
}

func TestOfflineDecisions(t *testing.T) {
	v := load(t)
	s := v.Signature
	store := &MemoryStore{}
	_ = store.Write(savedState(s))
	st := mk(t, "prod_test", s.PublicKey, store, "abc-123", "2026-12-05T00:00:00Z").Status()
	if !st.Valid || !st.Offline || st.License.Tier() != "Standard" || st.License.ActivationLimit() == nil || *st.License.ActivationLimit() != 2 {
		t.Errorf("valid offline: %s", st.Reason)
	}
	if !mk(t, "prod_test", s.PublicKey, store, "abc-123", "2026-12-05T00:00:00Z").Check(context.Background()).Valid {
		t.Error("no network: saved reply")
	}
	cases := []struct {
		product, key, machine, when string
		want                        Reason
	}{
		{"prod_test", s.PublicKey, "abc-123", "2026-12-16T00:00:00Z", ReasonOfflineTooLong},
		{"prod_test", s.PublicKey, "abc-123", "2026-12-05T00:00:00Z", ReasonClockChanged},
		{"prod_test", s.PublicKey, "other", "2026-12-20T00:00:00Z", ReasonWrongDevice},
		{"prod_x", s.PublicKey, "abc-123", "2026-12-20T00:00:00Z", ReasonWrongProduct},
		{"prod_test", s.OtherPublicKey, "abc-123", "2026-12-20T00:00:00Z", ReasonBadSignature},
	}
	for _, tc := range cases {
		if got := mk(t, tc.product, tc.key, store, tc.machine, tc.when).Status().Reason; got != tc.want {
			t.Errorf("%s: got %s", tc.want, got)
		}
	}
	if _, err := New(Options{ProductID: "p", AppVersion: "1"}); err == nil || !strings.Contains(err.Error(), "public signing key") {
		t.Error("keys required")
	}
	for _, bad := range [][]string{{"not-a-key"}, {s.PublicKey + "AAAA"}, {s.PublicKey, "not-a-key"}} {
		if _, err := New(Options{ProductID: "p", AppVersion: "1", PublicKeys: bad, Store: &MemoryStore{}}); err == nil || !strings.Contains(err.Error(), "isn't a purple signing key") {
			t.Errorf("malformed key refused: %v", bad)
		}
	}
	for _, b := range []string{"https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com"} {
		c, _ := New(Options{ProductID: "p", AppVersion: "1", PublicKeys: []string{s.PublicKey}, APIBase: b, Store: &MemoryStore{}})
		if c.APIBase() != "https://example.com" {
			t.Error("api base " + b)
		}
	}
}

func TestOfflineActivation(t *testing.T) {
	v := load(t)
	s := v.Signature
	store := &MemoryStore{}
	opts := func(machine string) Options {
		return Options{ProductID: "prod_test", PublicKeys: []string{s.PublicKey}, AppVersion: "1.0.0", Store: store, MachineID: machine, DeviceName: `Lab "PC"`, Now: at("2026-12-05T00:00:00Z"), APIBase: "http://127.0.0.1:9"}
	}
	c, _ := New(opts("abc-123"))
	var req map[string]any
	if err := json.Unmarshal([]byte(c.OfflineRequest()), &req); err != nil || req["format"] != "purple-activation-request" || req["fingerprint"] != c.DeviceID() || req["instance_name"] != `Lab "PC"` || req["created_at"] != "2026-12-05T00:00:00Z" {
		t.Errorf("request file: %v", req)
	}
	if c.ImportLicenseFile("hello").Reason != ReasonBadSignature {
		t.Error("junk refused")
	}
	file := func(payload string) string {
		return `{"format":"purple-license","v":1,"license_key":"K","instance_id":"inst-1","payload":"` + payload + `","signature":"` + s.Signature + `"}`
	}
	if c.ImportLicenseFile(file(s.TamperedPayload)).Reason != ReasonBadSignature {
		t.Error("tampered file refused")
	}
	if c.Status().Reason != ReasonNoLicense {
		t.Error("nothing saved after a bad file")
	}
	other, _ := New(opts("other-mac"))
	if other.ImportLicenseFile(file(s.Payload)).Reason != ReasonWrongDevice {
		t.Error("another computer refused")
	}
	if !c.ImportLicenseFile(file(s.Payload)).Valid || !c.Status().Valid {
		t.Error("imported and saved")
	}
}

func TestFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x", "lic.json")
	fs := FileStore{Path: path}
	if err := fs.Write("{}"); err != nil {
		t.Fatal(err)
	}
	if got, ok := fs.Read(); !ok || got != "{}" {
		t.Error("file store")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("file is private: %v", info.Mode().Perm())
		}
	}
	fs.Remove()
	if _, ok := fs.Read(); ok {
		t.Error("file removed")
	}
}

func TestManagedKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PURPLE_LICENSE_KEY", "")
	if ManagedLicenseKey("prod_b", "", "", "", dir) != "" {
		t.Error("no managed key")
	}
	_ = os.WriteFile(filepath.Join(dir, "prod_b.license-key"), []byte("  GOOD-FILE-1234\n"), 0o600)
	if ManagedLicenseKey("prod_b", "", "", "", dir) != "GOOD-FILE-1234" {
		t.Error("managed key from the file")
	}
	t.Setenv("PURPLE_LICENSE_KEY", "GOOD-ENVV-5678")
	if ManagedLicenseKey("prod_b", "", "", "", dir) != "GOOD-ENVV-5678" {
		t.Error("the environment comes first")
	}
	t.Setenv("PURPLE_LICENSE_KEY", "has a space")
	if ManagedLicenseKey("prod_b", "", "", "", dir) != "GOOD-FILE-1234" {
		t.Error("junk is ignored")
	}
}

func TestDownload(t *testing.T) {
	body := []byte("purple update file")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	sum := sha256.Sum256(body)
	c, _ := New(Options{ProductID: "p", AppVersion: "1", PublicKeys: []string{load(t).Signature.PublicKey}, Store: &MemoryStore{}, Proxy: "none"})
	dir := t.TempDir()
	var seen int64
	u := &Update{Version: "2.0.0", File: &UpdateFile{URL: srv.URL + "/f", SHA256: hex.EncodeToString(sum[:])}}
	if err := c.DownloadUpdate(context.Background(), u, filepath.Join(dir, "ok.bin"), func(n int64) { seen = n }); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "ok.bin")); string(got) != string(body) || seen != int64(len(body)) {
		t.Error("download")
	}
	u.File.SHA256 = strings.Repeat("0", 64)
	if err := c.DownloadUpdate(context.Background(), u, filepath.Join(dir, "bad.bin"), nil); err == nil {
		t.Error("bad checksum fails")
	}
	if _, err := os.Stat(filepath.Join(dir, "bad.bin")); err == nil {
		t.Error("bad file removed")
	}
}

func TestLive(t *testing.T) {
	path := os.Getenv("PURPLE_FIXTURE")
	if path == "" {
		t.Skip("PURPLE_FIXTURE isn't set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		API       string   `json:"api"`
		ProductID string   `json:"productId"`
		PublicKey string   `json:"publicKey"`
		Keys      []string `json:"keys"`
		OtherKey  string   `json:"otherKey"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	live := func(machine string, store Store, api string) *Client {
		c, err := New(Options{ProductID: f.ProductID, PublicKeys: []string{f.PublicKey}, AppVersion: "1.0.0", APIBase: api, Store: store, MachineID: machine, DeviceName: "Go Test PC", DisableHeartbeat: true})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	store := &MemoryStore{}
	p := live("go-a", store, f.API)
	if p.Status().Reason != ReasonNoLicense {
		t.Error("nothing yet")
	}
	if r := p.Activate(ctx, "PRPL-NOPE-NOPE-NOPE"); r.Valid || r.Reason != ReasonNoLicense || !strings.Contains(r.Message, "not found") {
		t.Errorf("wrong key: %+v", r)
	}
	if r := p.Activate(ctx, f.OtherKey); r.Reason != ReasonNoLicense {
		t.Error("other product's key")
	}
	r := p.Activate(ctx, f.Keys[0])
	if !r.Valid || r.Offline || r.License.Device() != p.DeviceID() || r.License.ActivationUsage() != 1 {
		t.Fatalf("activate: %s %s", r.Reason, r.Message)
	}
	inst := r.License.InstanceID()
	if st := p.Status(); !st.Valid || !st.Offline {
		t.Error("offline after activation")
	}
	if !p.Check(ctx).Valid {
		t.Error("online check")
	}
	if r := live("go-a", &MemoryStore{}, f.API).Activate(ctx, f.Keys[0]); r.License == nil || r.License.InstanceID() != inst || r.License.ActivationUsage() != 1 {
		t.Error("reinstall reuses the seat")
	}
	if r := live("go-b", &MemoryStore{}, f.API).Activate(ctx, f.Keys[0]); !r.Valid || r.License.ActivationUsage() != 2 {
		t.Error("second seat")
	}
	if r := live("go-c", &MemoryStore{}, f.API).Activate(ctx, f.Keys[0]); r.Valid || !strings.Contains(r.Message, "activation limit") {
		t.Error("third refused")
	}
	p.Activate(ctx, "PRPL-NOPE-NOPE-NOPE")
	if !p.Status().Valid {
		t.Error("typo doesn't sign out")
	}
	u := p.CheckForUpdates(ctx, UpdateOptions{Platform: "linux", Arch: "x64"})
	if u.Error != "" || !u.Available || u.Update.Version != "2.0.0" || len(u.Update.File.SHA256) != 64 || !strings.Contains(u.Update.NotesHTML, "<li>Faster</li>") {
		t.Errorf("update: %s", u.Error)
	}
	if ba := p.BetaAllowed(); !u.BetaAllowed || ba == nil || !*ba {
		t.Error("beta allowed")
	}
	p.SetBeta(true)
	if u := p.CheckForUpdates(ctx, UpdateOptions{Platform: "linux", Arch: "x64"}); u.Channel != "beta" || u.Update.Version != "2.1.0-beta.1" {
		t.Error("beta channel")
	}
	if err := p.Deactivate(ctx); err != nil || p.Status().Reason != ReasonNoLicense || !p.Beta() {
		t.Error("deactivate keeps beta choice")
	}
	s2 := &MemoryStore{}
	if !live("go-d", s2, f.API).Activate(ctx, f.Keys[1]).Valid {
		t.Error("activate key 2")
	}
	if d := live("go-d", s2, "http://127.0.0.1:9").Check(ctx); !d.Valid || !d.Offline {
		t.Error("unreachable: saved reply")
	}
	ts := &MemoryStore{}
	t1 := live("go-trial", ts, f.API).StartTrial(ctx)
	if !t1.Valid || !t1.License.Trial() || t1.LicenseKey != "" {
		t.Fatalf("trial starts: %s %s", t1.Reason, t1.Message)
	}
	if t2 := live("go-trial", ts, f.API).Status(); !t2.Valid || !t2.Offline || !t2.License.Trial() {
		t.Error("trial works offline")
	}
	if t2 := live("go-trial", &MemoryStore{}, f.API).StartTrial(ctx); t2.License == nil || t2.License.InstanceID() != t1.License.InstanceID() {
		t.Error("reinstall: same trial")
	}
	if t2 := live("go-trial", ts, f.API).Activate(ctx, f.Keys[2]); !t2.Valid || t2.License.Trial() {
		t.Error("a key replaces the trial")
	}
	if t3 := live("go-trial-2", &MemoryStore{}, "http://127.0.0.1:9").StartTrial(ctx); t3.Valid || t3.Reason != ReasonServer {
		t.Error("no network, no trial yet")
	}
}
