package meshbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// InboundSpec describes a server inbound or WireGuard/AWG endpoint managed by
// Server. Implementations are VLESSRealityInbound, Hysteria2Inbound,
// AWGInbound, and RawInboundSpec (the extension point for future protocols
// such as the XHTTP server).
type InboundSpec interface {
	InboundTag() string
	InboundType() string
	isEndpoint() bool
	buildJSON(listenPort uint16) ([]byte, error)
}

// User represents one authenticated user/device slot keyed by Key (for
// example "uid_N:d"). A slot normally authenticates with the single
// credential given directly by UUID/Flow/Password. During a credential
// rotation grace window a slot may need more than one live credential at
// once (for example while an old and a new key both remain valid); list
// those in Credentials instead, which then takes over from UUID/Flow/Password
// for that slot. Each credential gets its own underlying inbound user, so
// sessions and stats are tracked per credential, never collapsed across the
// slot (see Server.AddCredential, Server.RemoveCredential).
type User struct {
	Key      string
	UUID     string
	Flow     string
	Password string

	// Credentials, when non-empty, lists every credential for this slot and
	// UUID/Flow/Password above are ignored. Each entry must have a unique ID
	// when there is more than one (an empty ID is only valid alone).
	Credentials []Credential
}

// Credential is one authentication secret within a User slot. ID
// distinguishes credentials sharing the same slot Key (for example a short
// hash of the credential); it is also the suffix used to key that
// credential's own sessions and stats (Key if ID == "", otherwise
// "Key#ID" — see Server.Sessions, Server.KillSessions).
type Credential struct {
	ID       string
	UUID     string
	Flow     string
	Password string
}

// credentials returns every credential carried by u, including the legacy
// single credential encoded directly on UUID/Flow/Password when
// u.Credentials is empty. This keeps the single-credential path unchanged
// for callers that never set Credentials.
func (u User) credentials() []Credential {
	if len(u.Credentials) > 0 {
		return u.Credentials
	}
	return []Credential{{UUID: u.UUID, Flow: u.Flow, Password: u.Password}}
}

// credentialName returns the underlying inbound user name (and therefore the
// session/stats key) for one credential of slot key. A single-credential slot
// (credID == "") keeps using the slot key verbatim, so it matches the
// pre-existing wire format exactly.
func credentialName(key, credID string) string {
	if credID == "" {
		return key
	}
	return key + "#" + credID
}

// RealityConfig configures server-side Reality TLS camouflage.
type RealityConfig struct {
	// ServerName is the legacy single accepted SNI. When ServerNames is
	// non-empty, ServerNames takes over and ServerName is ignored. At least
	// one of ServerName or ServerNames must be set.
	ServerName string
	// ServerNames lists every SNI accepted by the REALITY inbound. When
	// non-empty, every listed name is accepted and ServerName is ignored.
	ServerNames         []string
	HandshakeServer     string
	HandshakeServerPort uint16
	PrivateKey          string
	ShortIDs            []string
	MaxTimeDifference   time.Duration
}

func (r RealityConfig) effectiveServerNames() ([]string, error) {
	if len(r.ServerNames) > 0 {
		out := make([]string, 0, len(r.ServerNames))
		seen := make(map[string]struct{}, len(r.ServerNames))
		for i, name := range r.ServerNames {
			if name == "" {
				return nil, fmt.Errorf("meshbox: vless reality ServerNames[%d] is empty", i)
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
		return out, nil
	}
	if r.ServerName == "" {
		return nil, errors.New("meshbox: vless reality requires ServerName or ServerNames")
	}
	return []string{r.ServerName}, nil
}

// V2RayTransportSpec is an extension point for VLESS transports (such as the XHTTP
// server). Raw must be a JSON object matching sing-box's transport
// options (including "type").
type V2RayTransportSpec struct {
	Raw json.RawMessage
}

// VLESSRealityInbound configures a VLESS+Reality (or VLESS+Reality+transport)
// server inbound.
type VLESSRealityInbound struct {
	Tag        string
	ListenAddr string
	ListenPort uint16
	Users      []User
	Reality    RealityConfig
	Transport  *V2RayTransportSpec
}

// InboundTag implements InboundSpec.
func (s VLESSRealityInbound) InboundTag() string { return s.Tag }

// InboundType implements InboundSpec.
func (s VLESSRealityInbound) InboundType() string { return "vless" }
func (s VLESSRealityInbound) isEndpoint() bool    { return false }

func (s VLESSRealityInbound) buildJSON(listenPort uint16) ([]byte, error) {
	if s.Tag == "" {
		return nil, errors.New("meshbox: vless inbound requires a tag")
	}
	serverNames, err := s.Reality.effectiveServerNames()
	if err != nil {
		return nil, err
	}
	if s.Reality.HandshakeServer == "" {
		return nil, errors.New("meshbox: vless reality requires HandshakeServer")
	}
	if s.Reality.PrivateKey == "" {
		return nil, errors.New("meshbox: vless reality requires PrivateKey")
	}
	listenAddr := s.ListenAddr
	if listenAddr == "" {
		listenAddr = "0.0.0.0"
	}
	hsPort := s.Reality.HandshakeServerPort
	if hsPort == 0 {
		hsPort = 443
	}
	shortIDs := s.Reality.ShortIDs
	if len(shortIDs) == 0 {
		shortIDs = []string{""}
	}
	users := make([]map[string]any, 0, len(s.Users))
	seen := make(map[string]struct{}, len(s.Users))
	for _, u := range s.Users {
		if u.Key == "" {
			return nil, errors.New("meshbox: vless user requires Key")
		}
		for _, cred := range u.credentials() {
			if cred.UUID == "" {
				return nil, fmt.Errorf("meshbox: vless user %q requires UUID", u.Key)
			}
			name := credentialName(u.Key, cred.ID)
			if _, dup := seen[name]; dup {
				return nil, fmt.Errorf("meshbox: duplicate user key %q", name)
			}
			seen[name] = struct{}{}
			entry := map[string]any{"name": name, "uuid": cred.UUID}
			if cred.Flow != "" {
				entry["flow"] = cred.Flow
			}
			users = append(users, entry)
		}
	}
	reality := map[string]any{
		"enabled": true,
		"handshake": map[string]any{
			"server":      s.Reality.HandshakeServer,
			"server_port": hsPort,
		},
		"private_key": s.Reality.PrivateKey,
		"short_id":    shortIDs,
	}
	if len(s.Reality.ServerNames) > 0 {
		reality["server_names"] = serverNames
	}
	if s.Reality.MaxTimeDifference > 0 {
		reality["max_time_difference"] = s.Reality.MaxTimeDifference.String()
	}
	cfg := map[string]any{
		"type":        "vless",
		"tag":         s.Tag,
		"listen":      listenAddr,
		"listen_port": listenPort,
		"users":       users,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": serverNames[0],
			"reality":     reality,
		},
	}
	if s.Transport != nil && len(s.Transport.Raw) > 0 {
		cfg["transport"] = s.Transport.Raw
	}
	return json.Marshal(cfg)
}

// TLSServerConfig configures standard TLS on server inbounds (such as Hysteria2).
type TLSServerConfig struct {
	ServerName      string
	ALPN            []string
	Certificate     []string
	CertificatePath string
	Key             []string
	KeyPath         string
}

// Hysteria2Inbound configures a Hysteria2 server inbound.
type Hysteria2Inbound struct {
	Tag                   string
	ListenAddr            string
	ListenPort            uint16
	Users                 []User
	TLS                   TLSServerConfig
	ObfsType              string
	ObfsPassword          string
	UpMbps                int
	DownMbps              int
	IgnoreClientBandwidth bool
	MasqueradeString      string
}

// InboundTag implements InboundSpec.
func (s Hysteria2Inbound) InboundTag() string { return s.Tag }

// InboundType implements InboundSpec.
func (s Hysteria2Inbound) InboundType() string { return "hysteria2" }
func (s Hysteria2Inbound) isEndpoint() bool    { return false }

func (s Hysteria2Inbound) buildJSON(listenPort uint16) ([]byte, error) {
	if s.Tag == "" {
		return nil, errors.New("meshbox: hysteria2 inbound requires a tag")
	}
	listenAddr := s.ListenAddr
	if listenAddr == "" {
		listenAddr = "0.0.0.0"
	}
	users := make([]map[string]any, 0, len(s.Users))
	seen := make(map[string]struct{}, len(s.Users))
	for _, u := range s.Users {
		if u.Key == "" {
			return nil, errors.New("meshbox: hysteria2 user requires Key")
		}
		for _, cred := range u.credentials() {
			if cred.Password == "" {
				return nil, fmt.Errorf("meshbox: hysteria2 user %q requires Password", u.Key)
			}
			name := credentialName(u.Key, cred.ID)
			if _, dup := seen[name]; dup {
				return nil, fmt.Errorf("meshbox: duplicate user key %q", name)
			}
			seen[name] = struct{}{}
			users = append(users, map[string]any{"name": name, "password": cred.Password})
		}
	}
	tlsCfg := map[string]any{"enabled": true}
	if s.TLS.ServerName != "" {
		tlsCfg["server_name"] = s.TLS.ServerName
	}
	if len(s.TLS.ALPN) > 0 {
		tlsCfg["alpn"] = s.TLS.ALPN
	}
	if len(s.TLS.Certificate) > 0 {
		tlsCfg["certificate"] = s.TLS.Certificate
	}
	if s.TLS.CertificatePath != "" {
		tlsCfg["certificate_path"] = s.TLS.CertificatePath
	}
	if len(s.TLS.Key) > 0 {
		tlsCfg["key"] = s.TLS.Key
	}
	if s.TLS.KeyPath != "" {
		tlsCfg["key_path"] = s.TLS.KeyPath
	}
	cfg := map[string]any{
		"type":        "hysteria2",
		"tag":         s.Tag,
		"listen":      listenAddr,
		"listen_port": listenPort,
		"users":       users,
		"tls":         tlsCfg,
	}
	if s.ObfsType != "" {
		cfg["obfs"] = map[string]any{"type": s.ObfsType, "password": s.ObfsPassword}
	}
	if s.UpMbps > 0 {
		cfg["up_mbps"] = s.UpMbps
	}
	if s.DownMbps > 0 {
		cfg["down_mbps"] = s.DownMbps
	}
	if s.IgnoreClientBandwidth {
		cfg["ignore_client_bandwidth"] = true
	}
	if s.MasqueradeString != "" {
		cfg["masquerade"] = map[string]any{"type": "string", "content": s.MasqueradeString}
	}
	return json.Marshal(cfg)
}

// AWGPeer configures one WireGuard/AmneziaWG peer on an AWGInbound.
type AWGPeer struct {
	UserKey             string
	PublicKey           string
	PreSharedKey        string
	AllowedIPs          []netip.Prefix
	Endpoint            string
	PersistentKeepalive string
	Reserved            []uint8
}

// AWGOptions configures AmneziaWG 2.0/3.0 obfuscation parameters.
type AWGOptions struct {
	Jc                     uint32
	Jmin                   uint32
	Jmax                   uint32
	S1                     uint32
	S2                     uint32
	S3                     uint32
	S4                     uint32
	H1                     string
	H2                     string
	H3                     string
	H4                     string
	I1                     string
	I2                     string
	I3                     string
	I4                     string
	I5                     string
	HeaderProtectionKey    string
	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         bool
	DisableCookies         bool
}

// AWGInbound configures a WireGuard / AmneziaWG server endpoint.
type AWGInbound struct {
	Tag        string
	Name       string
	System     bool
	MTU        uint32
	Addresses  []netip.Prefix
	PrivateKey string
	ListenPort uint16
	Peers      []AWGPeer
	AWG        *AWGOptions
}

// InboundTag implements InboundSpec.
func (s AWGInbound) InboundTag() string { return s.Tag }

// InboundType implements InboundSpec.
func (s AWGInbound) InboundType() string { return "wireguard" }
func (s AWGInbound) isEndpoint() bool    { return true }

func (s AWGInbound) buildJSON(listenPort uint16) ([]byte, error) {
	if s.Tag == "" {
		return nil, errors.New("meshbox: awg inbound requires a tag")
	}
	if s.PrivateKey == "" {
		return nil, errors.New("meshbox: awg inbound requires PrivateKey")
	}
	if len(s.Addresses) == 0 {
		return nil, errors.New("meshbox: awg inbound requires at least one address")
	}
	addrs := make([]string, len(s.Addresses))
	for i, a := range s.Addresses {
		addrs[i] = a.String()
	}
	peers := make([]map[string]any, 0, len(s.Peers))
	for _, p := range s.Peers {
		pm, err := awgPeerJSONMap(p)
		if err != nil {
			return nil, err
		}
		peers = append(peers, pm)
	}
	cfg := map[string]any{
		"type":        "wireguard",
		"tag":         s.Tag,
		"system":      s.System,
		"address":     addrs,
		"private_key": s.PrivateKey,
		"listen_port": listenPort,
		"peers":       peers,
	}
	if s.Name != "" {
		cfg["name"] = s.Name
	}
	if s.MTU > 0 {
		cfg["mtu"] = s.MTU
	}
	if s.AWG != nil {
		applyAWGOptionsMap(cfg, s.AWG)
	}
	return json.Marshal(cfg)
}

func awgPeerJSONMap(p AWGPeer) (map[string]any, error) {
	if p.PublicKey == "" {
		return nil, errors.New("meshbox: awg peer requires PublicKey")
	}
	if len(p.AllowedIPs) == 0 {
		return nil, errors.New("meshbox: awg peer requires AllowedIPs")
	}
	allowed := make([]string, len(p.AllowedIPs))
	for i, ip := range p.AllowedIPs {
		allowed[i] = ip.String()
	}
	pm := map[string]any{
		"public_key":  p.PublicKey,
		"allowed_ips": allowed,
	}
	if p.PreSharedKey != "" {
		pm["pre_shared_key"] = p.PreSharedKey
	}
	if p.Endpoint != "" {
		sa := M.ParseSocksaddr(p.Endpoint)
		pm["address"] = sa.AddrString()
		if sa.Port > 0 {
			pm["port"] = sa.Port
		}
	}
	if p.PersistentKeepalive != "" {
		pm["persistent_keepalive_interval"] = p.PersistentKeepalive
	}
	if len(p.Reserved) > 0 {
		pm["reserved"] = p.Reserved
	}
	return pm, nil
}

func applyAWGOptionsMap(cfg map[string]any, o *AWGOptions) {
	setUint := func(k string, v uint32) {
		if v != 0 {
			cfg[k] = v
		}
	}
	setStr := func(k, v string) {
		if v != "" {
			cfg[k] = v
		}
	}
	setUint("jc", o.Jc)
	setUint("jmin", o.Jmin)
	setUint("jmax", o.Jmax)
	setUint("s1", o.S1)
	setUint("s2", o.S2)
	setUint("s3", o.S3)
	setUint("s4", o.S4)
	setStr("h1", o.H1)
	setStr("h2", o.H2)
	setStr("h3", o.H3)
	setStr("h4", o.H4)
	setStr("i1", o.I1)
	setStr("i2", o.I2)
	setStr("i3", o.I3)
	setStr("i4", o.I4)
	setStr("i5", o.I5)
	setStr("header_protection_key", o.HeaderProtectionKey)
	setStr("content_padding_addition", o.ContentPaddingAddition)
	setStr("rekey_after_time", o.RekeyAfterTime)
	setStr("rekey_timeout", o.RekeyTimeout)
	setStr("reject_after_time", o.RejectAfterTime)
	setStr("keepalive_timeout", o.KeepaliveTimeout)
	setStr("max_handshake_attempts", o.MaxHandshakeAttempts)
	if o.RandomTrailers {
		cfg["random_trailers"] = true
	}
	if o.DisableCookies {
		cfg["disable_cookies"] = true
	}
}

// RawInboundSpec is an extension point allowing callers (such as the XHTTP server)
// to supply a raw sing-box inbound JSON object directly.
type RawInboundSpec struct {
	Tag      string
	Type     string
	Endpoint bool
	Raw      json.RawMessage
}

// InboundTag implements InboundSpec.
func (s RawInboundSpec) InboundTag() string { return s.Tag }

// InboundType implements InboundSpec.
func (s RawInboundSpec) InboundType() string { return s.Type }
func (s RawInboundSpec) isEndpoint() bool    { return s.Endpoint }
func (s RawInboundSpec) buildJSON(uint16) ([]byte, error) {
	if s.Tag == "" || len(s.Raw) == 0 {
		return nil, errors.New("meshbox: raw inbound requires Tag and Raw JSON")
	}
	return s.Raw, nil
}
