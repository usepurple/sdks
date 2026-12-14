package purple

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
)

func run(name string, args ...string) (int, string) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), string(out)
		}
		return -1, ""
	}
	return 0, string(out)
}

func RawMachineID() string {
	switch runtime.GOOS {
	case "windows":
		_, out := run("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid", "/reg:64")
		for _, line := range strings.Split(out, "\n") {
			i := strings.Index(strings.ToUpper(line), "REG_SZ")
			if strings.Contains(strings.ToLower(line), "machineguid") && i >= 0 {
				return strings.TrimSpace(line[i+6:])
			}
		}
	case "darwin":
		_, out := run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		if at := strings.Index(out, `"IOPlatformUUID"`); at >= 0 {
			rest := out[at:]
			if eq := strings.Index(rest, "="); eq >= 0 {
				rest = rest[eq+1:]
				q1 := strings.Index(rest, `"`)
				if q1 >= 0 {
					q2 := strings.Index(rest[q1+1:], `"`)
					if q2 > 0 {
						return rest[q1+1 : q1+1+q2]
					}
				}
			}
		}
	default:
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(p); err == nil {
				if v := strings.TrimSpace(string(b)); v != "" {
					return v
				}
			}
		}
	}
	h, _ := os.Hostname()
	return "host:" + h
}

var (
	integrityOnce sync.Once
	integrityMemo string
)

func IntegrityReport() string {
	integrityOnce.Do(func() {
		var signed *bool
		var signer, sha *string
		path, err := os.Executable()
		if err == nil {
			if p, err := filepath.EvalSymlinks(path); err == nil {
				path = p
			}
			switch runtime.GOOS {
			case "darwin":
				target := path
				if i := strings.Index(path, ".app/"); i >= 0 {
					target = path[:i+4]
				}
				code, _ := run("/usr/bin/codesign", "--verify", "--strict", target)
				switch code {
				case 0:
					t := true
					signed = &t
				case 1, 3:
					f := false
					signed = &f
				}
				if signed != nil && *signed {
					_, out := run("/usr/bin/codesign", "-dv", "--verbose=2", target)
					for _, line := range strings.Split(out, "\n") {
						if strings.HasPrefix(line, "TeamIdentifier=") {
							t := strings.TrimSpace(line[15:])
							if t != "" && t != "not set" {
								signer = &t
							}
						}
					}
				}
			case "windows":
				q := strings.ReplaceAll(path, "'", "''")
				_, out := run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$s = Get-AuthenticodeSignature -LiteralPath '"+q+"'; Write-Output $s.Status; Write-Output $s.SignerCertificate.Subject")
				lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
				status := ""
				if len(lines) > 0 {
					status = strings.TrimSpace(lines[0])
				}
				switch status {
				case "Valid", "NotTrusted":
					t := true
					signed = &t
				case "NotSigned", "HashMismatch":
					f := false
					signed = &f
				}
				if signed != nil && *signed && len(lines) > 1 {
					for _, part := range strings.Split(lines[1], ",") {
						p := strings.TrimSpace(part)
						if strings.HasPrefix(p, "CN=") {
							v := strings.TrimSpace(strings.Trim(p[3:], `"`))
							signer = &v
							break
						}
					}
				}
			}
			if f, err := os.Open(path); err == nil {
				h := sha256.New()
				if _, err := io.Copy(h, f); err == nil {
					v := hex.EncodeToString(h.Sum(nil))
					sha = &v
				}
				f.Close()
			}
		}
		osName := runtime.GOOS
		if osName == "windows" {
			osName = "win32"
		}
		b, _ := json.Marshal(struct {
			V      int     `json:"v"`
			OS     string  `json:"os"`
			Signed *bool   `json:"signed"`
			Signer *string `json:"signer"`
			SHA256 *string `json:"sha256"`
		}{1, osName, signed, signer, sha})
		integrityMemo = string(b)
	})
	return integrityMemo
}

func osVersion() string {
	switch runtime.GOOS {
	case "darwin":
		_, out := run("/usr/bin/sw_vers", "-productVersion")
		return strings.TrimSpace(out)
	case "windows":
		_, out := run("cmd", "/c", "ver")
		if i := strings.Index(out, "Version "); i >= 0 {
			return strings.TrimSpace(strings.TrimRight(out[i+8:], "]\r\n"))
		}
	case "linux":
		if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			v := strings.TrimSpace(string(b))
			if i := strings.IndexFunc(v, func(r rune) bool { return r != '.' && !unicode.IsDigit(r) }); i > 0 {
				v = v[:i]
			}
			return v
		}
	}
	return ""
}

func clean(s string) string {
	t := strings.TrimSpace(s)
	if len(t) < 4 || len(t) > 200 || strings.IndexFunc(t, unicode.IsSpace) >= 0 {
		return ""
	}
	return t
}

func ManagedLicenseKey(productID, bundleID, vendor, appName, stateDir string) string {
	if runtime.GOOS == "darwin" {
		bundle := bundleID
		if bundle == "" {
			bundle = ownBundleID()
		}
		if bundle != "" {
			if k := macManaged(bundle); k != "" {
				return k
			}
		}
	}
	if runtime.GOOS == "windows" && vendor != "" && appName != "" {
		for _, hive := range []string{"HKLM", "HKCU"} {
			if k := clean(regValue(hive+`\SOFTWARE\Policies\`+vendor+`\`+appName, "LicenseKey")); k != "" {
				return k
			}
		}
	}
	if k := clean(os.Getenv("PURPLE_LICENSE_KEY")); k != "" {
		return k
	}
	name := safeName(productID) + ".license-key"
	system := "/etc/purple"
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		system = filepath.Join(pd, "purple")
	}
	for _, dir := range []string{stateDir, system} {
		if dir == "" {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			if k := clean(string(b)); k != "" {
				return k
			}
		}
	}
	return ""
}

func (c *Client) ManagedKey() string {
	if c.o.DisableManagedKey {
		return ""
	}
	dir := filepath.Dir(defaultPath(c.o.ProductID))
	if f, ok := c.store.(FileStore); ok {
		dir = filepath.Dir(f.Path)
	} else if f, ok := c.store.(*FileStore); ok {
		dir = filepath.Dir(f.Path)
	}
	return ManagedLicenseKey(c.o.ProductID, c.o.BundleID, c.o.Vendor, c.o.AppName, dir)
}

func regValue(key, value string) string {
	_, out := run("reg", "query", key, "/v", value)
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "    ", 3)
		if len(parts) == 3 && strings.TrimSpace(parts[0]) == value && strings.HasPrefix(strings.TrimSpace(parts[1]), "REG_") {
			return strings.TrimSpace(parts[2])
		}
	}
	return ""
}

func ownBundleID() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	for d := filepath.Dir(exe); d != filepath.Dir(d); d = filepath.Dir(d) {
		plist := filepath.Join(d, "Info.plist")
		if filepath.Base(d) == "Contents" {
			if _, err := os.Stat(plist); err == nil {
				_, out := run("/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-", plist)
				return clean(out)
			}
		}
	}
	return ""
}

func macManaged(bundle string) string {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	for _, p := range []string{"/Library/Managed Preferences/" + name + "/" + bundle + ".plist", "/Library/Managed Preferences/" + bundle + ".plist"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		_, out := run("/usr/bin/plutil", "-extract", "LicenseKey", "raw", "-o", "-", p)
		if k := clean(out); k != "" {
			return k
		}
	}
	return ""
}

func transportFor(proxy string) (*http.Transport, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 30 * time.Second
	switch proxy {
	case "":
		tr.Proxy = http.ProxyFromEnvironment
	case "none":
		tr.Proxy = nil
	default:
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			return nil, errors.New("purple: Proxy must be \"none\" or an address like http://proxy.example:3128")
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return tr, nil
}

var vmPatterns = []struct {
	needles []string
	name    string
}{
	{[]string{" vmware"}, "vmware"},
	{[]string{" virtualbox", " innotek"}, "virtualbox"},
	{[]string{" parallels"}, "parallels"},
	{[]string{" qemu"}, "qemu"},
	{[]string{" kvm "}, "kvm"},
	{[]string{" xen ", " hvm domu "}, "xen"},
	{[]string{" bochs"}, "bochs"},
	{[]string{" bhyve"}, "bhyve"},
	{[]string{" virtualmac"}, "apple"},
	{[]string{" microsoft corporation virtual machine "}, "hyperv"},
	{[]string{" amazon ec2 "}, "amazon"},
	{[]string{" google compute engine "}, "google"},
	{[]string{" digitalocean"}, "digitalocean"},
	{[]string{" openstack"}, "openstack"},
	{[]string{" goldfish ", " ranchu ", " sdk gphone"}, "android_emulator"},
}

func VMClassify(vendor, product string, hypervisor bool) string {
	lower := strings.ToLower(vendor + " " + product)
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return ' '
	}, lower)
	text := " " + strings.Join(strings.Fields(cleaned), " ") + " "
	for _, p := range vmPatterns {
		for _, n := range p.needles {
			if strings.Contains(text, n) {
				return p.name
			}
		}
	}
	if hypervisor {
		return "other"
	}
	return ""
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func vmInputs() (string, string, bool) {
	switch runtime.GOOS {
	case "darwin":
		_, model := run("/usr/sbin/sysctl", "-n", "hw.model")
		_, vmm := run("/usr/sbin/sysctl", "-n", "kern.hv_vmm_present")
		return "", strings.TrimSpace(model), strings.TrimSpace(vmm) == "1"
	case "windows":
		key := `HKLM\HARDWARE\DESCRIPTION\System\BIOS`
		return regValue(key, "SystemManufacturer"), regValue(key, "SystemProductName"), false
	}
	const dmi = "/sys/class/dmi/id/"
	var parts []string
	for _, p := range []string{dmi + "sys_vendor", dmi + "board_vendor", "/sys/hypervisor/type"} {
		if v := readTrimmed(p); v != "" {
			parts = append(parts, v)
		}
	}
	flags := ""
	for _, line := range strings.Split(readTrimmed("/proc/cpuinfo"), "\n") {
		if strings.HasPrefix(line, "flags") {
			flags = line
			break
		}
	}
	return strings.Join(parts, " "), readTrimmed(dmi + "product_name"), strings.Contains(" "+flags+" ", " hypervisor ")
}

var vmOnce struct {
	sync.Once
	name string
}

func VMReport() string {
	vmOnce.Do(func() {
		vendor, product, hypervisor := vmInputs()
		vmOnce.name = VMClassify(vendor, product, hypervisor)
	})
	return vmOnce.name
}
