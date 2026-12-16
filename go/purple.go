package purple

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Version = "1.3.0"

const unreachable = "Couldn't reach the license server. Check your internet connection and try again."

type Reason string

const (
	ReasonNone            Reason = ""
	ReasonNoLicense       Reason = "no_license"
	ReasonNotActivated    Reason = "not_activated"
	ReasonExpired         Reason = "expired"
	ReasonDisabled        Reason = "disabled"
	ReasonWrongProduct    Reason = "wrong_product"
	ReasonWrongDevice     Reason = "wrong_device"
	ReasonOfflineTooLong  Reason = "offline_too_long"
	ReasonClockChanged    Reason = "clock_changed"
	ReasonBadSignature    Reason = "bad_signature"
	ReasonServer          Reason = "server"
	ReasonNoSeats         Reason = "no_seats"
	ReasonWrongVersion    Reason = "wrong_version"
	ReasonNoLaunches      Reason = "no_launches"
	ReasonActivationLimit Reason = "activation_limit"
	ReasonTampered        Reason = "tampered"
	ReasonVMLimit         Reason = "vm_limit"
)

type SignedLicense struct {
	Raw map[string]any
}

func (l *SignedLicense) str(k string) string {
	if v, ok := l.Raw[k].(string); ok {
		return v
	}
	return ""
}

func (l *SignedLicense) num(k string) *float64 {
	if v, ok := l.Raw[k].(float64); ok {
		return &v
	}
	return nil
}

func (l *SignedLicense) flag(k string) bool {
	v, _ := l.Raw[k].(bool)
	return v
}

func (l *SignedLicense) date(k string) *time.Time { return parseTime(l.str(k)) }

func (l *SignedLicense) intPtr(k string) *int {
	if n := l.num(k); n != nil {
		v := int(*n)
		return &v
	}
	return nil
}

func (l *SignedLicense) int64Ptr(k string) *int64 {
	if n := l.num(k); n != nil {
		v := int64(*n)
		return &v
	}
	return nil
}

func (l *SignedLicense) LicenseID() string          { return l.str("license_id") }
func (l *SignedLicense) ProductID() string          { return l.str("product_id") }
func (l *SignedLicense) TierID() string             { return l.str("tier_id") }
func (l *SignedLicense) Tier() string               { return l.str("tier") }
func (l *SignedLicense) Status() string             { return l.str("status") }
func (l *SignedLicense) Valid() bool                { return l.flag("valid") }
func (l *SignedLicense) InstanceID() string         { return l.str("instance_id") }
func (l *SignedLicense) Device() string             { return l.str("device") }
func (l *SignedLicense) ActivationLimit() *int      { return l.intPtr("activation_limit") }
func (l *SignedLicense) ExpiresAt() *time.Time      { return l.date("expires_at") }
func (l *SignedLicense) LaunchLimit() *int          { return l.intPtr("launch_limit") }
func (l *SignedLicense) LaunchesLeft() *int         { return l.intPtr("launches_left") }
func (l *SignedLicense) CheckedAt() *time.Time      { return l.date("checked_at") }
func (l *SignedLicense) ValidUntil() *time.Time     { return l.date("valid_until") }
func (l *SignedLicense) TestMode() bool             { return l.flag("test_mode") }
func (l *SignedLicense) Floating() bool             { return l.flag("floating") }
func (l *SignedLicense) LeaseExpiresAt() *time.Time { return l.date("lease_expires_at") }
func (l *SignedLicense) HeartbeatSeconds() *int     { return l.intPtr("heartbeat_seconds") }
func (l *SignedLicense) ErrorCode() string          { return l.str("error_code") }
func (l *SignedLicense) Trial() bool                { return l.flag("trial") }
func (l *SignedLicense) UsageLimit() *int64         { return l.int64Ptr("usage_limit") }
func (l *SignedLicense) UsageLeft() *int64          { return l.int64Ptr("usage_left") }
func (l *SignedLicense) UsagePeriod() string        { return l.str("usage_period") }
func (l *SignedLicense) UsageResetsAt() *time.Time  { return l.date("usage_resets_at") }

func (l *SignedLicense) ActivationUsage() int {
	if n := l.num("activation_usage"); n != nil {
		return int(*n)
	}
	return 0
}

func (l *SignedLicense) UsageUsed() int64 {
	if n := l.num("usage_used"); n != nil {
		return int64(*n)
	}
	return 0
}

func (l *SignedLicense) Features() []string {
	out := []string{}
	if list, ok := l.Raw["features"].([]any); ok {
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

type LicenseState struct {
	Valid           bool
	Reason          Reason
	Message         string
	Offline         bool
	License         *SignedLicense
	LicenseKey      string
	RegistrationURL string
	ErrorCode       string
}

func (s LicenseState) ValidUntil() *time.Time {
	if s.License == nil {
		return nil
	}
	return s.License.ValidUntil()
}

type Usage struct {
	Limit    *int64
	Used     int64
	Left     *int64
	ResetsAt *time.Time
}

type Bundle struct {
	ID     string
	Name   string
	TierID string
	Tier   string
}

type UsageResult struct {
	OK        bool
	ErrorCode string
	Message   string
	Usage     Usage
}

type UpdateFile struct {
	URL         string
	Filename    string
	Size        int64
	SHA256      string
	EdSignature string
	Platform    string
	Arch        string
	MinOS       string
}

type Update struct {
	Version    string
	Build      string
	Channel    string
	ReleasedAt string
	Notes      string
	NotesHTML  string
	Install    string
	PageURL    string
	Critical   bool
	File       *UpdateFile
}

type UpdateCheck struct {
	Available      bool
	Update         *Update
	Channel        string
	BetaAllowed    bool
	BlockedVersion string
	BlockedMessage string
	Error          string
}

type Store interface {
	Read() (string, bool)
	Write(text string) error
	Remove()
}

type FileStore struct{ Path string }

func (f FileStore) Read() (string, bool) {
	b, err := os.ReadFile(f.Path)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func (f FileStore) Write(text string) error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if runtime.GOOS == "windows" {
		_ = os.Remove(f.Path)
	}
	return os.Rename(tmp, f.Path)
}

func (f FileStore) Remove() { _ = os.Remove(f.Path) }

type MemoryStore struct {
	mu   sync.Mutex
	text string
	set  bool
}

func (m *MemoryStore) Read() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.text, m.set
}

func (m *MemoryStore) Write(text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.text, m.set = text, true
	return nil
}

func (m *MemoryStore) Remove() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.text, m.set = "", false
}

type Options struct {
	ProductID             string
	PublicKeys            []string
	AppVersion            string
	AppReleasedAt         string
	APIBase               string
	DeviceName            string
	Store                 Store
	Timeout               time.Duration
	Now                   func() time.Time
	MachineID             string
	Proxy                 string
	HTTPClient            *http.Client
	DisableManagedKey     bool
	DisableIntegrityCheck bool
	DisableVMCheck        bool
	AntiDebug             bool
	Vendor                string
	AppName               string
	BundleID              string
	DisableHeartbeat      bool
	OnStateChange         func(LicenseState)
}

type Client struct {
	o           Options
	store       Store
	http        *http.Client
	now         func() time.Time
	gate        sync.Mutex
	device      string
	deviceMu    sync.Once
	timerMu     sync.Mutex
	timer       *time.Timer
	lastValid   *bool
	closed      bool
	refreshMu   sync.Mutex
	refreshing  bool
	lastRefresh time.Time
}

func New(o Options) (*Client, error) {
	if strings.TrimSpace(o.ProductID) == "" {
		return nil, errors.New("purple: ProductID is required")
	}
	if len(o.PublicKeys) == 0 {
		return nil, errors.New("purple: add your public signing key (Settings, Developers) to PublicKeys")
	}
	if strings.TrimSpace(o.AppVersion) == "" {
		return nil, errors.New("purple: AppVersion is required")
	}
	for _, k := range o.PublicKeys {
		if b := fromBase64(k); len(b) != 32 {
			return nil, errors.New("purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys")
		}
	}
	o.APIBase = normalizeAPIBase(o.APIBase)
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	c := &Client{o: o, store: o.Store, now: o.Now}
	if c.store == nil {
		c.store = FileStore{Path: defaultPath(o.ProductID)}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if o.HTTPClient != nil {
		c.http = o.HTTPClient
	} else {
		tr, err := transportFor(o.Proxy)
		if err != nil {
			return nil, err
		}
		c.http = &http.Client{Transport: tr, Timeout: o.Timeout}
	}
	return c, nil
}

func (c *Client) APIBase() string { return c.o.APIBase }

func normalizeAPIBase(b string) string {
	if b == "" {
		b = "https://api.usepurple.dev"
	}
	b = strings.TrimRight(b, "/")
	if strings.HasSuffix(b, "/v1") {
		b = strings.TrimRight(strings.TrimSuffix(b, "/v1"), "/")
	}
	return b
}

func safeName(productID string) string {
	var b strings.Builder
	for _, r := range productID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func defaultPath(productID string) string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "purple", safeName(productID)+".json")
}

func fromBase64(s string) []byte {
	t := strings.TrimSpace(s)
	t = strings.NewReplacer("-", "+", "_", "/").Replace(t)
	t = strings.TrimRight(t, "=")
	b, err := base64.RawStdEncoding.DecodeString(t)
	if err != nil {
		return nil
	}
	return b
}

func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

func VerifySignature(payload, signature string, publicKeys []string) bool {
	sig := fromBase64(signature)
	if len(sig) != 64 {
		return false
	}
	for _, k := range publicKeys {
		pk := fromBase64(k)
		if len(pk) == 32 && ed25519.Verify(ed25519.PublicKey(pk), []byte(payload), sig) {
			return true
		}
	}
	return false
}

func DeviceIDFor(productID, machineID string) string {
	sum := sha256.Sum256([]byte("purple-device-v1:" + productID + ":" + strings.ToLower(strings.TrimSpace(machineID))))
	return hex.EncodeToString(sum[:])
}

func (c *Client) DeviceID() string {
	c.deviceMu.Do(func() {
		m := c.o.MachineID
		if m == "" {
			m = RawMachineID()
		}
		c.device = DeviceIDFor(c.o.ProductID, m)
	})
	return c.device
}

func (c *Client) deviceName() string {
	if c.o.DeviceName != "" {
		return c.o.DeviceName
	}
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

func OpenSealed(deviceSecret, instanceID, nonceB64URL, dataB64URL string) (string, bool) {
	key, nonce, data := fromBase64(deviceSecret), fromBase64(nonceB64URL), fromBase64(dataB64URL)
	if key == nil || nonce == nil || data == nil {
		return "", false
	}
	plain := chachaPolyOpen(key, nonce, data, []byte(instanceID))
	if plain == nil {
		return "", false
	}
	return string(plain), true
}

type saved struct {
	LicenseKey   string
	InstanceID   string
	Payload      string
	Signature    string
	LatestSeen   *time.Time
	Beta         bool
	BetaAllowed  *bool
	Trial        bool
	Floating     bool
	DeviceSecret string
}

func optStr(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func optBool(m map[string]any, k string) *bool {
	if v, ok := m[k].(bool); ok {
		return &v
	}
	return nil
}

func (c *Client) load() saved {
	var s saved
	t, ok := c.store.Read()
	if !ok || t == "" {
		return s
	}
	var j map[string]any
	if json.Unmarshal([]byte(t), &j) != nil {
		return s
	}
	if v, _ := j["v"].(float64); v != 1 {
		return s
	}
	s.LicenseKey = optStr(j, "license_key")
	s.InstanceID = optStr(j, "instance_id")
	s.Payload = optStr(j, "payload")
	s.Signature = optStr(j, "signature")
	s.LatestSeen = parseTime(optStr(j, "latest_seen"))
	s.Beta, _ = j["beta"].(bool)
	s.BetaAllowed = optBool(j, "beta_allowed")
	s.Trial, _ = j["trial"].(bool)
	s.Floating, _ = j["floating"].(bool)
	s.DeviceSecret = optStr(j, "device_secret")
	return s
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (c *Client) save(s saved) {
	var b bytes.Buffer
	b.WriteString(`{"v":1`)
	field := func(k string, v any) {
		enc, _ := json.Marshal(v)
		b.WriteString(`,"` + k + `":`)
		b.Write(enc)
	}
	field("license_key", nullable(s.LicenseKey))
	field("instance_id", nullable(s.InstanceID))
	field("payload", nullable(s.Payload))
	field("signature", nullable(s.Signature))
	if s.LatestSeen != nil {
		field("latest_seen", s.LatestSeen.UTC().Format("2006-01-02T15:04:05.000Z"))
	} else {
		field("latest_seen", nil)
	}
	field("beta", s.Beta)
	if s.BetaAllowed != nil {
		field("beta_allowed", *s.BetaAllowed)
	} else {
		field("beta_allowed", nil)
	}
	if s.Trial {
		field("trial", true)
	}
	if s.Floating {
		field("floating", true)
	}
	secret := s.DeviceSecret
	if secret == "" {
		secret = c.load().DeviceSecret
	}
	if secret != "" {
		field("device_secret", secret)
	}
	b.WriteByte('}')
	_ = c.store.Write(b.String())
}

func (c *Client) deviceSecret() string {
	c.gate.Lock()
	defer c.gate.Unlock()
	s := c.load()
	if s.DeviceSecret != "" {
		return s.DeviceSecret
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	s.DeviceSecret = base64.RawURLEncoding.EncodeToString(raw)
	c.save(s)
	return s.DeviceSecret
}

func decode(payload string) *SignedLicense {
	raw := fromBase64(payload)
	if raw == nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil
	}
	return &SignedLicense{Raw: m}
}

func reasonFor(code string, fallback Reason) Reason {
	switch code {
	case "key_not_found":
		return ReasonNoLicense
	case "instance_not_found":
		return ReasonNotActivated
	case "disabled":
		return ReasonDisabled
	case "expired":
		return ReasonExpired
	case "wrong_version":
		return ReasonWrongVersion
	case "no_launches":
		return ReasonNoLaunches
	case "activation_limit":
		return ReasonActivationLimit
	case "no_seats":
		return ReasonNoSeats
	case "tampered":
		return ReasonTampered
	case "vm_limit":
		return ReasonVMLimit
	}
	return fallback
}

var keptRefusals = map[string]bool{"disabled": true, "expired": true, "wrong_version": true, "no_launches": true, "tampered": true, "vm_limit": true}

func no(s saved, why Reason, offline bool, msg string, lic *SignedLicense) LicenseState {
	return LicenseState{Valid: false, Reason: why, Offline: offline, Message: msg, LicenseKey: s.LicenseKey, License: lic}
}

func (c *Client) judge(s *saved, payload, signature string, offline bool, msg string) LicenseState {
	if !VerifySignature(payload, signature, c.o.PublicKeys) {
		return no(*s, ReasonBadSignature, offline, msg, nil)
	}
	lic := decode(payload)
	if lic == nil {
		return no(*s, ReasonBadSignature, offline, msg, nil)
	}
	out := func(why Reason) LicenseState {
		r := no(*s, why, offline, msg, lic)
		r.Valid = why == ReasonNone
		return r
	}
	if lic.ProductID() != c.o.ProductID {
		return out(ReasonWrongProduct)
	}
	if lic.Status() == "disabled" {
		return out(ReasonDisabled)
	}
	if !lic.Valid() {
		fallback := ReasonServer
		if lic.Status() == "expired" {
			fallback = ReasonExpired
		}
		return out(reasonFor(lic.ErrorCode(), fallback))
	}
	if lic.InstanceID() == "" || lic.InstanceID() != s.InstanceID {
		return out(ReasonNotActivated)
	}
	if lic.Device() != "" && lic.Device() != c.DeviceID() {
		return out(ReasonWrongDevice)
	}
	t := c.now()
	var latest time.Time
	if s.LatestSeen != nil {
		latest = *s.LatestSeen
	}
	if ca := lic.CheckedAt(); ca != nil && ca.After(latest) {
		latest = *ca
	}
	if offline && !latest.IsZero() && t.Before(latest.Add(-24*time.Hour)) {
		return out(ReasonClockChanged)
	}
	if t.After(latest) {
		s.LatestSeen = &t
		c.save(*s)
	}
	if offline {
		if vu := lic.ValidUntil(); vu == nil || t.After(*vu) {
			if lic.LaunchLimit() != nil {
				return out(ReasonNotActivated)
			}
			return out(ReasonOfflineTooLong)
		}
	}
	return out(ReasonNone)
}

func (c *Client) Status() LicenseState {
	c.gate.Lock()
	defer c.gate.Unlock()
	return c.statusLocked()
}

func (c *Client) statusLocked() LicenseState {
	s := c.load()
	if s.LicenseKey == "" && !(s.Trial && s.Payload != "") {
		return no(s, ReasonNoLicense, true, "", nil)
	}
	if s.Payload == "" || s.Signature == "" || s.InstanceID == "" {
		return no(s, ReasonNotActivated, true, "", nil)
	}
	return c.judge(&s, s.Payload, s.Signature, true, "")
}

func (c *Client) Features() []string {
	st := c.Status()
	if !st.Valid || st.License == nil {
		return []string{}
	}
	return st.License.Features()
}

func (c *Client) HasFeature(code string) bool {
	for _, f := range c.Features() {
		if f == code {
			return true
		}
	}
	return false
}

func hasCode(st LicenseState, code string) bool {
	if !st.Valid || st.License == nil {
		return false
	}
	for _, f := range st.License.Features() {
		if f == code {
			return true
		}
	}
	return false
}

func (c *Client) CheckFeature(ctx context.Context, code string) bool {
	if code == "" {
		return false
	}
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return false
	}
	nonce := base64.RawURLEncoding.EncodeToString(b)
	st := c.checkOnce(ctx, map[string]string{"feature": code, "nonce": nonce, "count_launch": "false"})
	if !hasCode(st, code) {
		return false
	}
	return st.Offline || st.License.str("nonce") == nonce
}

func (c *Client) Verify(feature ...string) bool {
	st := c.Status()
	c.refreshIfStale(st)
	if !st.Valid {
		return false
	}
	for _, f := range feature {
		if !hasCode(st, f) {
			return false
		}
	}
	return true
}

func IsStrictCheckpoint(productID, appVersion, seed, name string) bool {
	h := sha256.Sum256([]byte("purple-checkpoint-v1:" + productID + ":" + appVersion + ":" + seed + ":" + name))
	return h[0] < 128
}

func DebuggerAttached() bool { return nativeDebugger() }

func (c *Client) Checkpoint(name string, feature ...string) bool {
	if name == "" || !c.Verify(feature...) {
		return false
	}
	seed := ""
	if l := c.Status().License; l != nil {
		seed = l.str("check_seed")
	}
	if !IsStrictCheckpoint(c.o.ProductID, c.o.AppVersion, seed, name) {
		return true
	}
	if !c.o.DisableIntegrityCheck && strings.Contains(IntegrityReport(), `"signed":false`) {
		return false
	}
	if c.o.AntiDebug && DebuggerAttached() {
		return false
	}
	return true
}

func (c *Client) refreshIfStale(st LicenseState) {
	if st.LicenseKey == "" && !(st.License != nil && st.License.Trial()) {
		return
	}
	now := c.now()
	if st.License != nil {
		if ca := st.License.CheckedAt(); ca != nil && now.Sub(*ca) < 24*time.Hour {
			return
		}
	}
	c.refreshMu.Lock()
	if c.refreshing || (!c.lastRefresh.IsZero() && now.Sub(c.lastRefresh) < time.Hour) {
		c.refreshMu.Unlock()
		return
	}
	c.refreshing, c.lastRefresh = true, now
	c.refreshMu.Unlock()
	go func() {
		defer func() {
			_ = recover()
			c.refreshMu.Lock()
			c.refreshing = false
			c.refreshMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), c.o.Timeout*3)
		defer cancel()
		c.checkOnce(ctx, map[string]string{"count_launch": "false"})
	}()
}

func (c *Client) Usage() Usage {
	lic := c.Status().License
	if lic == nil {
		return Usage{}
	}
	return Usage{Limit: lic.UsageLimit(), Used: lic.UsageUsed(), Left: lic.UsageLeft(), ResetsAt: lic.UsageResetsAt()}
}

func (c *Client) Bundle() *Bundle {
	lic := c.Status().License
	if lic == nil {
		return nil
	}
	b, ok := lic.Raw["bundle"].(map[string]any)
	if !ok {
		return nil
	}
	id, ok := b["id"].(string)
	if !ok {
		return nil
	}
	s := func(k string) string { v, _ := b[k].(string); return v }
	return &Bundle{ID: id, Name: s("name"), TierID: s("tier_id"), Tier: s("tier")}
}

func (c *Client) ProtectedValues() map[string]string {
	out := map[string]string{}
	st := c.Status()
	if !st.Valid || st.License == nil {
		return out
	}
	p, ok := st.License.Raw["protected"].(map[string]any)
	if !ok || optStr(p, "alg") != "chacha20-poly1305" {
		return out
	}
	s := c.load()
	if s.DeviceSecret == "" || s.InstanceID == "" {
		return out
	}
	text, ok := OpenSealed(s.DeviceSecret, s.InstanceID, optStr(p, "nonce"), optStr(p, "data"))
	if !ok {
		return out
	}
	var j map[string]any
	if json.Unmarshal([]byte(text), &j) == nil {
		for k, v := range j {
			if sv, ok := v.(string); ok {
				out[k] = sv
			}
		}
	}
	return out
}

func (c *Client) ProtectedValue(name string) (string, bool) {
	v, ok := c.ProtectedValues()[name]
	return v, ok
}

func (c *Client) OfflineRequest() string {
	type req struct {
		Format       string `json:"format"`
		V            int    `json:"v"`
		ProductID    string `json:"product_id"`
		Fingerprint  string `json:"fingerprint"`
		InstanceName string `json:"instance_name"`
		AppVersion   string `json:"app_version"`
		CreatedAt    string `json:"created_at"`
	}
	b, _ := json.MarshalIndent(req{"purple-activation-request", 1, c.o.ProductID, c.DeviceID(), c.deviceName(), c.o.AppVersion, c.now().UTC().Format("2006-01-02T15:04:05Z")}, "", "  ")
	return string(b) + "\n"
}

func (c *Client) ImportLicenseFile(text string) LicenseState {
	c.gate.Lock()
	defer c.gate.Unlock()
	var f map[string]any
	_ = json.Unmarshal([]byte(text), &f)
	key, inst, payload, sig := optStr(f, "license_key"), optStr(f, "instance_id"), optStr(f, "payload"), optStr(f, "signature")
	v, _ := f["v"].(float64)
	if optStr(f, "format") != "purple-license" || v != 1 || key == "" || inst == "" || payload == "" || sig == "" {
		return LicenseState{Reason: ReasonBadSignature, Offline: true, Message: "That isn't a purple license file."}
	}
	prev := c.load()
	s := saved{LicenseKey: key, InstanceID: inst, Payload: payload, Signature: sig, LatestSeen: prev.LatestSeen, Beta: prev.Beta, BetaAllowed: prev.BetaAllowed}
	r := c.judge(&s, payload, sig, true, "")
	if r.Valid {
		c.save(s)
	} else {
		c.save(prev)
	}
	return r
}

type reply struct {
	status int
	json   map[string]any
}

func (r reply) obj(k string) map[string]any {
	m, _ := r.json[k].(map[string]any)
	return m
}

func (r reply) str(k string) string { return optStr(r.json, k) }

func (r reply) flag(k string) bool {
	v, _ := r.json[k].(bool)
	return v
}

func (c *Client) send(ctx context.Context, path, contentType string, body []byte) reply {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.o.APIBase+path, bytes.NewReader(body))
	if err != nil {
		return reply{}
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "purple-go/"+Version)
	res, err := c.http.Do(req)
	if err != nil {
		return reply{}
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return reply{}
	}
	var j map[string]any
	if json.Unmarshal(data, &j) != nil {
		return reply{}
	}
	return reply{status: res.StatusCode, json: j}
}

func (c *Client) postJSON(ctx context.Context, path string, body map[string]any) reply {
	b, _ := json.Marshal(body)
	return c.send(ctx, path, "application/json", b)
}

func (c *Client) call(ctx context.Context, kind string, s saved, amount int64, extra ...map[string]string) reply {
	body := map[string]any{"license_key": s.LicenseKey, "product_id": c.o.ProductID, "app_version": c.o.AppVersion}
	if c.o.AppReleasedAt != "" {
		body["app_released_at"] = c.o.AppReleasedAt
	}
	if kind == "activate" {
		body["instance_name"] = c.deviceName()
		body["fingerprint"] = c.DeviceID()
	} else {
		body["instance_id"] = s.InstanceID
	}
	if kind != "deactivate" {
		body["device_secret"] = c.deviceSecret()
		if !c.o.DisableIntegrityCheck {
			if rep := IntegrityReport(); rep != "" {
				body["integrity"] = rep
			}
		}
		if !c.o.DisableVMCheck {
			if vm := VMReport(); vm != "" {
				body["vm"] = vm
			}
		}
	}
	if kind == "use" {
		body["amount"] = strconv.FormatInt(amount, 10)
	}
	for _, e := range extra {
		for k, v := range e {
			body[k] = v
		}
	}
	return c.postJSON(ctx, "/v1/licenses/"+kind, body)
}

func (c *Client) StartTrial(ctx context.Context) LicenseState {
	return c.startTrial(ctx, nil)
}

func (c *Client) startTrial(ctx context.Context, extra map[string]string) LicenseState {
	s := c.load()
	if s.LicenseKey != "" {
		if extra != nil {
			return c.checkOnce(ctx, extra)
		}
		return c.Check(ctx)
	}
	trialBody := map[string]any{"product_id": c.o.ProductID, "fingerprint": c.DeviceID(), "instance_name": c.deviceName(), "app_version": c.o.AppVersion}
	if !c.o.DisableVMCheck {
		if vm := VMReport(); vm != "" {
			trialBody["vm"] = vm
		}
	}
	for _, k := range []string{"nonce", "feature"} {
		if v := extra[k]; v != "" {
			trialBody[k] = v
		}
	}
	r := c.postJSON(ctx, "/v1/trials/start", trialBody)
	block := r.obj("purple")
	payload, sig, msg := optStr(block, "payload"), optStr(block, "signature"), r.str("error")
	if payload == "" || sig == "" {
		if s.Trial && s.Payload != "" && (r.status == 0 || r.status >= 500) {
			return c.Status()
		}
		if r.status == 0 {
			msg = unreachable
		}
		return LicenseState{Reason: reasonFor(r.str("error_code"), ReasonServer), Offline: r.status == 0, Message: msg}
	}
	c.gate.Lock()
	defer c.gate.Unlock()
	t := saved{Trial: true, Payload: payload, Signature: sig, LatestSeen: s.LatestSeen, Beta: s.Beta, BetaAllowed: s.BetaAllowed}
	if lic := decode(payload); lic != nil {
		t.InstanceID = lic.InstanceID()
	}
	res := c.judge(&t, payload, sig, false, msg)
	if res.License != nil && res.License.Trial() {
		c.save(t)
	}
	return res
}

func (c *Client) Activate(ctx context.Context, licenseKey string) LicenseState {
	return c.afterCheck(c.activateOnce(ctx, licenseKey, nil), false)
}

func (c *Client) activateOnce(ctx context.Context, licenseKey string, extra map[string]string) LicenseState {
	prev := c.load()
	s := saved{LicenseKey: strings.TrimSpace(licenseKey), LatestSeen: prev.LatestSeen, Beta: prev.Beta, BetaAllowed: prev.BetaAllowed}
	r := c.call(ctx, "activate", s, 0, extra)
	if r.status == 0 {
		return no(s, ReasonServer, true, unreachable, nil)
	}
	block := r.obj("purple")
	payload, sig, msg := optStr(block, "payload"), optStr(block, "signature"), r.str("error")
	if !r.flag("activated") || payload == "" || sig == "" {
		var lic *SignedLicense
		if payload != "" {
			lic = decode(payload)
		}
		code := r.str("error_code")
		fallback := ReasonServer
		switch {
		case r.status == 404:
			fallback = ReasonNoLicense
		case lic != nil && lic.Status() == "expired":
			fallback = ReasonExpired
		case lic != nil && lic.Status() == "disabled":
			fallback = ReasonDisabled
		}
		if code == "no_seats" {
			c.gate.Lock()
			s.Floating = true
			c.save(s)
			c.gate.Unlock()
		}
		n := no(s, reasonFor(code, fallback), false, msg, lic)
		n.RegistrationURL = optStr(r.obj("registration"), "url")
		n.ErrorCode = code
		return n
	}
	c.gate.Lock()
	defer c.gate.Unlock()
	lic := decode(payload)
	s.InstanceID = optStr(r.obj("instance"), "id")
	if s.InstanceID == "" && lic != nil {
		s.InstanceID = lic.InstanceID()
	}
	s.Payload, s.Signature = payload, sig
	s.Floating = lic != nil && lic.Floating()
	c.save(s)
	return c.judge(&s, payload, sig, false, msg)
}

func (c *Client) Check(ctx context.Context) LicenseState {
	return c.afterCheck(c.checkOnce(ctx, nil), false)
}

func (c *Client) checkOnce(ctx context.Context, extra map[string]string) LicenseState {
	s := c.load()
	if managed := c.ManagedKey(); managed != "" && managed != s.LicenseKey {
		r := c.activateOnce(ctx, managed, extra)
		if r.Valid || s.LicenseKey == "" {
			return r
		}
		s = c.load()
	}
	if s.LicenseKey == "" && s.Trial {
		return c.startTrial(ctx, extra)
	}
	if s.LicenseKey != "" && s.InstanceID == "" && s.Floating {
		return c.activateOnce(ctx, s.LicenseKey, extra)
	}
	if s.LicenseKey == "" || s.InstanceID == "" {
		return c.Status()
	}
	r := c.call(ctx, "validate", s, 0, extra)
	if r.status == 0 || r.status >= 500 {
		return c.Status()
	}
	block := r.obj("purple")
	payload, sig, msg := optStr(block, "payload"), optStr(block, "signature"), r.str("error")
	wasFloating := s.Floating
	if !wasFloating && s.Payload != "" {
		if l := decode(s.Payload); l != nil && l.Floating() {
			wasFloating = true
		}
	}
	code := r.str("error_code")
	instanceGone := code == "instance_not_found" || (code == "" && strings.Contains(msg, "instance"))
	if wasFloating && r.status == 404 && instanceGone {
		return c.activateOnce(ctx, s.LicenseKey, extra)
	}
	if code == "no_seats" {
		var lic *SignedLicense
		if payload != "" {
			lic = decode(payload)
		}
		n := no(s, ReasonNoSeats, false, msg, lic)
		n.ErrorCode = code
		return n
	}
	c.gate.Lock()
	defer c.gate.Unlock()
	if r.status == 404 {
		s.Payload, s.Signature = "", ""
		if instanceGone {
			s.InstanceID = ""
		}
		c.save(s)
		why := ReasonNoLicense
		if instanceGone {
			why = ReasonNotActivated
		}
		gone := no(s, why, false, msg, nil)
		gone.ErrorCode = code
		return gone
	}
	if payload == "" || sig == "" {
		return c.statusLocked()
	}
	s.Payload, s.Signature = payload, sig
	var signed *SignedLicense
	if VerifySignature(payload, sig, c.o.PublicKeys) {
		signed = decode(payload)
	}
	refusal := code
	if refusal == "" && signed != nil {
		refusal = signed.ErrorCode()
	}
	if signed != nil && (signed.Valid() || keptRefusals[refusal]) {
		c.save(s)
	}
	state := c.judge(&s, payload, sig, false, msg)
	state.ErrorCode = code
	return state
}

func (c *Client) afterCheck(state LicenseState, automatic bool) LicenseState {
	c.Stop()
	c.timerMu.Lock()
	changed := c.lastValid != nil && *c.lastValid != state.Valid
	v := state.Valid
	c.lastValid = &v
	closed := c.closed
	c.timerMu.Unlock()
	if automatic && changed && c.o.OnStateChange != nil {
		func() {
			defer func() { _ = recover() }()
			c.o.OnStateChange(state)
		}()
	}
	floating := (state.License != nil && state.License.Floating()) || c.load().Floating
	if !closed && floating && state.LicenseKey != "" && !c.o.DisableHeartbeat && (state.Valid || state.Reason == ReasonNoSeats || state.Offline) {
		every := 60
		if state.Valid && !state.Offline {
			every = 600
			if hb := state.License.HeartbeatSeconds(); hb != nil {
				every = *hb
			}
			if every < 60 {
				every = 60
			}
		}
		c.timerMu.Lock()
		if !c.closed {
			c.timer = time.AfterFunc(time.Duration(every)*time.Second, func() {
				ctx, cancel := context.WithTimeout(context.Background(), c.o.Timeout*3)
				defer cancel()
				c.afterCheck(c.checkOnce(ctx, nil), true)
			})
		}
		c.timerMu.Unlock()
	}
	return state
}

func (c *Client) Stop() {
	c.timerMu.Lock()
	defer c.timerMu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}

func (c *Client) Close() error {
	c.timerMu.Lock()
	c.closed = true
	c.timerMu.Unlock()
	c.Stop()
	return nil
}

func (c *Client) Release(ctx context.Context) error {
	c.Stop()
	s := c.load()
	var lic *SignedLicense
	if s.Payload != "" {
		lic = decode(s.Payload)
	}
	if lic == nil || !lic.Floating() || s.LicenseKey == "" || s.InstanceID == "" {
		return nil
	}
	r := c.call(ctx, "deactivate", s, 0)
	if r.status == 0 {
		return errors.New("Couldn't reach the license server. The seat comes back on its own in a few minutes.")
	}
	if !r.flag("deactivated") && r.status != 404 {
		return errors.New(r.str("error"))
	}
	c.gate.Lock()
	defer c.gate.Unlock()
	s.InstanceID, s.Payload, s.Signature, s.Floating = "", "", "", true
	c.save(s)
	return nil
}

func (c *Client) Deactivate(ctx context.Context) error {
	c.Stop()
	s := c.load()
	if s.LicenseKey == "" || s.InstanceID == "" {
		c.Forget()
		return nil
	}
	r := c.call(ctx, "deactivate", s, 0)
	if r.status == 0 {
		return errors.New(unreachable)
	}
	if !r.flag("deactivated") && r.status != 404 {
		return errors.New(r.str("error"))
	}
	c.Forget()
	return nil
}

func (c *Client) Forget() {
	c.gate.Lock()
	defer c.gate.Unlock()
	s := c.load()
	c.save(saved{Beta: s.Beta, BetaAllowed: s.BetaAllowed})
}

func (c *Client) RecordUsage(ctx context.Context, amount int64) (UsageResult, error) {
	if amount == 0 || amount > 1000000 || amount < -1000000 {
		return UsageResult{}, errors.New("purple: amount must be a whole number from 1 to 1,000,000, or from -1 to -1,000,000")
	}
	s := c.load()
	if s.LicenseKey == "" || s.InstanceID == "" {
		return UsageResult{ErrorCode: "not_activated", Usage: c.Usage()}, nil
	}
	r := c.call(ctx, "use", s, amount)
	if r.status == 0 || r.status >= 500 {
		return UsageResult{ErrorCode: "unreachable", Usage: c.Usage()}, nil
	}
	block := r.obj("purple")
	payload, sig := optStr(block, "payload"), optStr(block, "signature")
	if payload != "" && sig != "" && VerifySignature(payload, sig, c.o.PublicKeys) {
		if lic := decode(payload); lic != nil && lic.Valid() && lic.InstanceID() == s.InstanceID {
			c.gate.Lock()
			t := c.load()
			t.Payload, t.Signature = payload, sig
			c.save(t)
			c.gate.Unlock()
		}
	}
	if r.flag("used") {
		return UsageResult{OK: true, Usage: c.Usage()}, nil
	}
	code := r.str("error_code")
	if code == "" {
		code = "server"
	}
	return UsageResult{ErrorCode: code, Message: r.str("error"), Usage: c.Usage()}, nil
}

func (c *Client) Beta() bool { return c.load().Beta }

func (c *Client) SetBeta(on bool) {
	c.gate.Lock()
	defer c.gate.Unlock()
	s := c.load()
	s.Beta = on
	c.save(s)
}

func (c *Client) BetaAllowed() *bool { return c.load().BetaAllowed }

func thisPlatform() string {
	switch runtime.GOOS {
	case "darwin":
		return "mac"
	case "windows":
		return "windows"
	}
	return "linux"
}

func thisArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	case "amd64":
		return "x64"
	case "386":
		return "x86"
	}
	return ""
}

type UpdateOptions struct {
	Beta     *bool
	Platform string
	Arch     string
}

func (c *Client) CheckForUpdates(ctx context.Context, opts UpdateOptions) UpdateCheck {
	s := c.load()
	q := url.Values{}
	q.Set("product_id", c.o.ProductID)
	q.Set("version", c.o.AppVersion)
	platform, arch := opts.Platform, opts.Arch
	if platform == "" {
		platform = thisPlatform()
	}
	if arch == "" {
		arch = thisArch()
	}
	q.Set("platform", platform)
	q.Set("arch", arch)
	beta := s.Beta
	if opts.Beta != nil {
		beta = *opts.Beta
	}
	if beta {
		q.Set("channel", "beta")
	} else {
		q.Set("channel", "stable")
	}
	if v := osVersion(); v != "" {
		q.Set("os_version", v)
	}
	if s.LicenseKey != "" {
		q.Set("license_key", s.LicenseKey)
	}
	if s.InstanceID != "" {
		q.Set("instance_id", s.InstanceID)
	}
	out := UpdateCheck{Channel: "stable", BetaAllowed: s.BetaAllowed != nil && *s.BetaAllowed}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.o.APIBase+"/v1/updates", strings.NewReader(q.Encode()))
	if err != nil {
		out.Error = "Couldn't reach the update server."
		return out
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "purple-go/"+Version)
	res, err := c.http.Do(req)
	if err != nil {
		out.Error = "Couldn't reach the update server."
		return out
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	var j map[string]any
	if json.Unmarshal(data, &j) != nil {
		out.Error = fmt.Sprintf("The update server answered with HTTP %d.", res.StatusCode)
		return out
	}
	r := reply{status: res.StatusCode, json: j}
	if res.StatusCode != 200 {
		out.Error = r.str("error")
		if out.Error == "" {
			out.Error = fmt.Sprintf("HTTP %d", res.StatusCode)
		}
		return out
	}
	out.BetaAllowed = r.flag("beta_allowed")
	if s.BetaAllowed == nil || *s.BetaAllowed != out.BetaAllowed {
		c.gate.Lock()
		t := c.load()
		b := out.BetaAllowed
		t.BetaAllowed = &b
		c.save(t)
		c.gate.Unlock()
	}
	out.Available = r.flag("update_available")
	if ch := r.str("channel"); ch != "" {
		out.Channel = ch
	}
	if l := r.obj("latest"); l != nil {
		u := &Update{Version: optStr(l, "version"), Build: optStr(l, "build"), Channel: optStr(l, "channel"), ReleasedAt: optStr(l, "released_at"),
			Notes: optStr(l, "notes"), NotesHTML: optStr(l, "notes_html"), Install: optStr(l, "install"), PageURL: optStr(l, "page_url")}
		u.Critical, _ = l["critical"].(bool)
		if u.Channel == "" {
			u.Channel = "stable"
		}
		if u.Install == "" {
			u.Install = "in_app"
		}
		if f, ok := l["file"].(map[string]any); ok {
			size, _ := f["size"].(float64)
			u.File = &UpdateFile{URL: optStr(f, "url"), Filename: optStr(f, "filename"), Size: int64(size), SHA256: optStr(f, "sha256"),
				EdSignature: optStr(f, "ed_signature"), Platform: optStr(f, "platform"), Arch: optStr(f, "arch"), MinOS: optStr(f, "min_os")}
		}
		out.Update = u
	}
	if out.Update != nil && CompareVersions(out.Update.Version, c.o.AppVersion) <= 0 {
		out.Update = nil
	}
	out.Available = out.Available && out.Update != nil
	if b := r.obj("blocked"); b != nil && CompareVersions(optStr(b, "version"), c.o.AppVersion) > 0 {
		out.BlockedVersion = optStr(b, "version")
		out.BlockedMessage = optStr(b, "message")
	}
	return out
}

func CompareVersions(a, b string) int {
	split := func(v string) ([]string, []string) {
		t := strings.TrimSpace(v)
		if len(t) > 0 && (t[0] == 'v' || t[0] == 'V') {
			t = t[1:]
		}
		main, pre, _ := strings.Cut(t, "-")
		parts := strings.Split(strings.NewReplacer("+", ".", "_", ".").Replace(main), ".")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		if pre == "" {
			return parts, nil
		}
		return parts, strings.Split(pre, ".")
	}
	digits := func(s string) bool {
		if s == "" {
			return false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	part := func(x, y string) int {
		xn, yn := digits(x), digits(y)
		if xn && yn {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				if len(x) < len(y) {
					return -1
				}
				return 1
			}
			return strings.Compare(x, y)
		}
		if xn != yn {
			if xn {
				return 1
			}
			return -1
		}
		return strings.Compare(x, y)
	}
	at := func(list []string, i int) string {
		if i < len(list) {
			return list[i]
		}
		return "0"
	}
	am, ap := split(a)
	bm, bp := split(b)
	for i := 0; i < len(am) || i < len(bm); i++ {
		if d := part(at(am, i), at(bm, i)); d != 0 {
			return d
		}
	}
	switch {
	case ap == nil && bp == nil:
		return 0
	case ap == nil:
		return 1
	case bp == nil:
		return -1
	}
	for i := 0; i < len(ap) || i < len(bp); i++ {
		if i >= len(ap) {
			return -1
		}
		if i >= len(bp) {
			return 1
		}
		if d := part(ap[i], bp[i]); d != 0 {
			return d
		}
	}
	return 0
}

func (c *Client) DownloadUpdate(ctx context.Context, u *Update, path string, progress func(int64)) error {
	if u == nil || u.File == nil {
		return errors.New("purple: this update has no file to download; open its PageURL instead")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.File.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "purple-go/"+Version)
	client := &http.Client{Transport: c.http.Transport}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("purple: the download failed (HTTP %d)", res.StatusCode)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	h := sha256.New()
	buf := make([]byte, 81920)
	var got int64
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				os.Remove(path)
				return werr
			}
			got += int64(n)
			if progress != nil {
				progress(got)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			os.Remove(path)
			return rerr
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), u.File.SHA256) {
		os.Remove(path)
		return errors.New("purple: the downloaded file doesn't match its checksum, so it was deleted. Try again")
	}
	return nil
}
