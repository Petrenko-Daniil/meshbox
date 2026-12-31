package meshbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

// ServerConfig configures an in-process meshbox Server instance.
type ServerConfig struct {
	// LogLevel is the sing-box log level. Default "warn".
	LogLevel string
	// RawConfig optionally supplies the base sing-box JSON configuration.
	// When empty, a minimal config with a "direct" outbound and final route
	// is created.
	RawConfig json.RawMessage
}

type inboundManagerCtrl interface {
	StartInbound(tag string) error
	Remove(tag string) error
}

type endpointManagerCtrl interface {
	StartEndpointTag(tag string) error
	Remove(tag string) error
}

type vlessUserUpdater interface {
	UpdateUsers(users []option.VLESSUser)
}

type hysteria2UserUpdater interface {
	UpdateUsers(users []option.Hysteria2User)
	CloseUserSessions(userKey string) int
}

type wireguardPeerManager interface {
	AddPeer(peer option.WireGuardPeer) error
	RemovePeer(publicKey string) error
	ReplacePeers(peers []option.WireGuardPeer) error
}

type managedEntry struct {
	typ        string
	isEndpoint bool
	port       uint16
}

// Server manages in-process server inbounds/endpoints, online users, AWG peers,
// and live user session termination without restarting the box.
type Server struct {
	box     *Box
	tracker *sessionTracker

	mu        sync.RWMutex
	routingMu sync.Mutex // serializes ApplyRouting and Close without holding mu during StartOutbound/ReplaceRules
	started   bool
	starting  bool
	startDone chan struct{}
	closed    bool
	entries   map[string]managedEntry
	users     map[string][]User
	userIndex map[string]map[string]struct{} // allowed credential names per inbound tag, mirrors users
	awgPeer   map[string][]AWGPeer
	// awgIPs maps endpoint tag -> peer prefix -> userKey for session attribution.
	awgIPs   map[string][]awgPrefixOwner
	awgUsers map[string]map[string]struct{}           // allowed userKeys per endpoint tag, mirrors awgIPs
	awgExact map[string]map[netip.Addr]awgPrefixOwner // exact /32 and /128 winners per endpoint tag, mirrors awgIPs
}

type awgPrefixOwner struct {
	prefix  netip.Prefix
	peer    string
	userKey string
}

// NewServer constructs an in-process meshbox Server. Call Start before expecting
// traffic; inbounds may be added before or after Start.
func NewServer(cfg ServerConfig) (*Server, error) {
	raw := cfg.RawConfig
	if len(raw) == 0 {
		lvl := cfg.LogLevel
		if lvl == "" {
			lvl = "warn"
		}
		var err error
		raw, err = json.Marshal(map[string]any{
			"log": map[string]any{"level": lvl},
			"outbounds": []any{
				map[string]any{"type": "direct", "tag": "direct"},
			},
			"route": map[string]any{"final": "direct"},
		})
		if err != nil {
			return nil, err
		}
	}
	b, err := New(Options{RawConfig: raw})
	if err != nil {
		return nil, err
	}
	s := &Server{
		box:       b,
		entries:   make(map[string]managedEntry),
		users:     make(map[string][]User),
		userIndex: make(map[string]map[string]struct{}),
		awgPeer:   make(map[string][]AWGPeer),
		awgIPs:    make(map[string][]awgPrefixOwner),
		awgUsers:  make(map[string]map[string]struct{}),
		awgExact:  make(map[string]map[netip.Addr]awgPrefixOwner),
	}
	s.tracker = newSessionTracker(s.resolveAWGUser)
	s.tracker.isUserAllowed = s.isUserAllowed
	s.tracker.outboundExists = s.outboundExists
	b.Router().AppendTracker(s.tracker)
	return s, nil
}

func (s *Server) isUserAllowed(inboundTag, userKey string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.entries[inboundTag]
	if entry.isEndpoint {
		_, allowed := s.awgUsers[inboundTag][userKey]
		return allowed
	}
	if !ok || (entry.typ != "vless" && entry.typ != "hysteria2") {
		return true
	}
	_, allowed := s.userIndex[inboundTag][userKey]
	return allowed
}

func (s *Server) outboundExists(tag string) bool {
	_, ok := s.box.Outbound().Outbound(tag)
	return ok
}

// An empty user key is valid for an unlabelled peer. A missing prefix
// on a managed endpoint, however, must never authorize queued traffic.
func (s *Server) resolveAWGUser(tag string, source netip.Addr) (string, string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owners, managed := s.awgIPs[tag]
	if !managed {
		return "", "", true
	}
	// Single-address prefixes (/32, /128) have the maximum bit length for their
	// address family, so no overlapping prefix can be more specific; awgExact
	// stores the last such entry in owners to match the >= tie-break below.
	if o, ok := s.awgExact[tag][source]; ok {
		return o.userKey, o.peer, true
	}
	var best awgPrefixOwner
	for _, o := range owners {
		if o.prefix.Contains(source) && o.prefix.Bits() >= best.prefix.Bits() {
			best = o
		}
	}
	return best.userKey, best.peer, best.prefix.IsValid()
}

// Start starts the server box and any inbounds already registered.
func (s *Server) Start() error {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return errors.New("meshbox: server is closed")
		}
		if s.started {
			s.mu.Unlock()
			return nil
		}
		if s.starting {
			done := s.startDone
			s.mu.Unlock()
			<-done
			continue
		}
		done := make(chan struct{})
		s.starting = true
		s.startDone = done
		s.mu.Unlock()

		err := s.box.Start()

		s.mu.Lock()
		s.starting = false
		s.startDone = nil
		if err == nil {
			s.started = true
		}
		close(done)
		s.mu.Unlock()
		return err
	}
}

// Close shuts down the server box and all inbounds/sessions.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	done := s.startDone
	s.mu.Unlock()
	if done != nil {
		<-done
	}
	s.routingMu.Lock()
	defer s.routingMu.Unlock()
	err := s.box.Close()
	s.tracker.killAll()
	return err
}

// Box returns the underlying meshbox Box.
func (s *Server) Box() *Box { return s.box }

// UpsertInbound creates or replaces a server inbound (VLESS+Reality, Hysteria2,
// WireGuard/AmneziaWG, or RawInboundSpec) in-process.
func (s *Server) UpsertInbound(spec InboundSpec) error {
	if spec == nil {
		return errors.New("meshbox: nil inbound spec")
	}
	tag := spec.InboundTag()
	if tag == "" {
		return errors.New("meshbox: inbound tag is required")
	}

	s.mu.Lock()
	for s.starting {
		done := s.startDone
		s.mu.Unlock()
		<-done
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("meshbox: server is closed")
	}

	port, err := resolveInboundPort(spec)
	if err != nil {
		return err
	}
	raw, err := spec.buildJSON(port)
	if err != nil {
		return err
	}
	if port == 0 {
		var lp struct {
			ListenPort uint16 `json:"listen_port"`
		}
		if json.Unmarshal(raw, &lp) == nil {
			port = lp.ListenPort
		}
	}

	if spec.isEndpoint() {
		epOpt, err := sjson.UnmarshalExtendedContext[option.Endpoint](s.box.Context(), raw)
		if err != nil {
			return fmt.Errorf("meshbox: parse endpoint %q: %w", tag, err)
		}
		if err := s.removeLocked(tag); err != nil {
			return err
		}
		logger := s.box.box.LogFactory().NewLogger(fmt.Sprintf("endpoint/%s[%s]", epOpt.Type, tag))
		epCtx := adapter.WithContext(s.box.Context(), &adapter.InboundContext{Outbound: tag})
		if err := s.box.Endpoint().Create(epCtx, s.box.Router(), logger, tag, epOpt.Type, epOpt.Options); err != nil {
			return fmt.Errorf("meshbox: create endpoint %q: %w", tag, err)
		}
		if s.started {
			ctrl, ok := s.box.Endpoint().(endpointManagerCtrl)
			if !ok {
				return errors.New("meshbox: endpoint manager does not support online start")
			}
			if err := ctrl.StartEndpointTag(tag); err != nil {
				_ = ctrl.Remove(tag)
				return fmt.Errorf("meshbox: start endpoint %q: %w", tag, err)
			}
		}
		s.entries[tag] = managedEntry{typ: epOpt.Type, isEndpoint: true, port: port}
		if awg, ok := spec.(AWGInbound); ok {
			s.setAWGPeersLocked(tag, awg.Peers)
		} else if wgOpt, ok := epOpt.Options.(*option.WireGuardEndpointOptions); ok {
			peers := make([]AWGPeer, 0, len(wgOpt.Peers))
			for _, p := range wgOpt.Peers {
				ep := ""
				if p.Address != "" {
					if p.Port > 0 {
						ep = net.JoinHostPort(p.Address, fmt.Sprintf("%d", p.Port))
					} else {
						ep = p.Address
					}
				}
				peers = append(peers, AWGPeer{
					PublicKey:           p.PublicKey,
					PreSharedKey:        p.PreSharedKey,
					AllowedIPs:          slices.Clone(p.AllowedIPs),
					Endpoint:            ep,
					PersistentKeepalive: string(p.PersistentKeepaliveInterval),
					Reserved:            slices.Clone(p.Reserved),
				})
			}
			s.setAWGPeersLocked(tag, peers)
		}
		return nil
	}

	inOpt, err := sjson.UnmarshalExtendedContext[option.Inbound](s.box.Context(), raw)
	if err != nil {
		return fmt.Errorf("meshbox: parse inbound %q: %w", tag, err)
	}
	if err := s.removeLocked(tag); err != nil {
		return err
	}
	logger := s.box.box.LogFactory().NewLogger(fmt.Sprintf("inbound/%s[%s]", inOpt.Type, tag))
	if err := s.box.Inbound().Create(s.box.Context(), s.box.Router(), logger, tag, inOpt.Type, inOpt.Options); err != nil {
		return fmt.Errorf("meshbox: create inbound %q: %w", tag, err)
	}
	if s.started {
		ctrl, ok := s.box.Inbound().(inboundManagerCtrl)
		if !ok {
			return errors.New("meshbox: inbound manager does not support online start")
		}
		if err := ctrl.StartInbound(tag); err != nil {
			_ = ctrl.Remove(tag)
			return fmt.Errorf("meshbox: start inbound %q: %w", tag, err)
		}
	}
	s.entries[tag] = managedEntry{typ: inOpt.Type, isEndpoint: false, port: port}
	switch v := spec.(type) {
	case VLESSRealityInbound:
		s.setUsersLocked(tag, cloneUsers(v.Users))
	case Hysteria2Inbound:
		s.setUsersLocked(tag, cloneUsers(v.Users))
	default:
		switch opts := inOpt.Options.(type) {
		case *option.VLESSInboundOptions:
			users := make([]User, 0, len(opts.Users))
			for _, u := range opts.Users {
				users = append(users, User{Key: u.Name, UUID: u.UUID, Flow: u.Flow})
			}
			s.setUsersLocked(tag, users)
		case *option.Hysteria2InboundOptions:
			users := make([]User, 0, len(opts.Users))
			for _, u := range opts.Users {
				users = append(users, User{Key: u.Name, Password: u.Password})
			}
			s.setUsersLocked(tag, users)
		}
	}
	return nil
}

func (s *Server) removeLocked(tag string) error {
	prev, exists := s.entries[tag]
	if !exists {
		return nil
	}
	if prev.isEndpoint {
		ctrl, ok := s.box.Endpoint().(endpointManagerCtrl)
		if !ok {
			return errors.New("meshbox: endpoint manager does not support online remove")
		}
		if err := ctrl.Remove(tag); err != nil {
			return fmt.Errorf("meshbox: remove endpoint %q: %w", tag, err)
		}
		delete(s.awgPeer, tag)
		delete(s.awgIPs, tag)
		delete(s.awgUsers, tag)
		delete(s.awgExact, tag)
	} else {
		ctrl, ok := s.box.Inbound().(inboundManagerCtrl)
		if !ok {
			return errors.New("meshbox: inbound manager does not support online remove")
		}
		if err := ctrl.Remove(tag); err != nil {
			return fmt.Errorf("meshbox: remove inbound %q: %w", tag, err)
		}
		delete(s.users, tag)
		delete(s.userIndex, tag)
	}
	delete(s.entries, tag)
	s.tracker.authRev.Add(1)
	s.tracker.killInbound(tag)
	return nil
}

// RemoveInbound stops and removes the inbound or endpoint identified by tag.
func (s *Server) RemoveInbound(tag string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("meshbox: server is closed")
	}
	return s.removeLocked(tag)
}

// Inbounds returns the sorted list of active inbound/endpoint tags.
func (s *Server) Inbounds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.entries))
	for tag := range s.entries {
		out = append(out, tag)
	}
	slices.Sort(out)
	return out
}

// InboundPort returns the resolved listening port of a managed inbound/endpoint.
func (s *Server) InboundPort(tag string) (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[tag]
	if !ok {
		return 0, fmt.Errorf("meshbox: unknown inbound %q", tag)
	}
	return e.port, nil
}

// AddUser adds or replaces one user (keyed by User.Key) on a running inbound.
func (s *Server) AddUser(tag string, user User) error {
	if user.Key == "" {
		return errors.New("meshbox: user Key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := slices.Clone(s.users[tag])
	replaced := false
	for i := range cur {
		if cur[i].Key == user.Key {
			cur[i] = user
			replaced = true
			break
		}
	}
	if !replaced {
		cur = append(cur, user)
	}
	return s.replaceUsersLocked(tag, cur)
}

// RemoveUser removes userKey from the inbound identified by tag without
// restarting the box.
func (s *Server) RemoveUser(tag string, userKey string) error {
	if userKey == "" {
		return errors.New("meshbox: userKey is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := slices.Clone(s.users[tag])
	cur = slices.DeleteFunc(cur, func(u User) bool { return u.Key == userKey })
	return s.replaceUsersLocked(tag, cur)
}

// AddCredential adds or replaces one credential (matched by Credential.ID)
// within an existing user slot keyed by key, on a running inbound. The
// slot's other live credentials, and their sessions, are left undisturbed;
// only the inbound's auth list is updated and re-published atomically. The
// slot (tag, key) must already exist — use AddUser to create it first.
func (s *Server) AddCredential(tag, key string, cred Credential) error {
	if key == "" {
		return errors.New("meshbox: user Key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := slices.Clone(s.users[tag])
	idx := -1
	for i := range cur {
		if cur[i].Key == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("meshbox: unknown user %q on inbound %q", key, tag)
	}
	u := cur[idx]
	creds := slices.Clone(u.credentials())
	replaced := false
	for i := range creds {
		if creds[i].ID == cred.ID {
			creds[i] = cred
			replaced = true
			break
		}
	}
	if !replaced {
		creds = append(creds, cred)
	}
	u.Credentials = creds
	// Credentials now takes over from the legacy single-credential fields;
	// clear them so the slot value does not carry stale, unused data.
	u.UUID, u.Flow, u.Password = "", "", ""
	cur[idx] = u
	return s.replaceUsersLocked(tag, cur)
}

// RemoveCredential removes one credential by ID from an existing user slot,
// keeping the slot's remaining credential(s) and their sessions live. It
// refuses to remove a slot's last remaining credential — use RemoveUser to
// delete the whole slot instead.
func (s *Server) RemoveCredential(tag, key, credentialID string) error {
	if key == "" {
		return errors.New("meshbox: user Key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := slices.Clone(s.users[tag])
	idx := -1
	for i := range cur {
		if cur[i].Key == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("meshbox: unknown user %q on inbound %q", key, tag)
	}
	u := cur[idx]
	creds := u.credentials()
	if len(creds) <= 1 {
		return fmt.Errorf("meshbox: user %q has only one credential; use RemoveUser to remove the slot", key)
	}
	next := make([]Credential, 0, len(creds)-1)
	found := false
	for _, c := range creds {
		if c.ID == credentialID {
			found = true
			continue
		}
		next = append(next, c)
	}
	if !found {
		return fmt.Errorf("meshbox: unknown credential %q for user %q", credentialID, key)
	}
	u.Credentials = next
	u.UUID, u.Flow, u.Password = "", "", ""
	cur[idx] = u
	return s.replaceUsersLocked(tag, cur)
}

// ReplaceUsers atomically replaces the full user list on the inbound tag.
func (s *Server) ReplaceUsers(tag string, users []User) error {
	seen := make(map[string]struct{}, len(users))
	for _, u := range users {
		if u.Key == "" {
			return errors.New("meshbox: user Key is required")
		}
		if _, dup := seen[u.Key]; dup {
			return fmt.Errorf("meshbox: duplicate user key %q", u.Key)
		}
		seen[u.Key] = struct{}{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceUsersLocked(tag, slices.Clone(users))
}

// Users returns a snapshot of the configured users on inbound tag.
func (s *Server) Users(tag string) ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[tag]; !ok {
		return nil, fmt.Errorf("meshbox: unknown inbound %q", tag)
	}
	return cloneUsers(s.users[tag]), nil
}

func (s *Server) replaceUsersLocked(tag string, users []User) error {
	if s.closed {
		return errors.New("meshbox: server is closed")
	}
	entry, ok := s.entries[tag]
	if !ok {
		return fmt.Errorf("meshbox: unknown inbound %q", tag)
	}
	if entry.isEndpoint {
		return fmt.Errorf("meshbox: inbound %q is an endpoint, not a user inbound", tag)
	}
	in, found := s.box.Inbound().Get(tag)
	if !found {
		return fmt.Errorf("meshbox: inbound %q not registered", tag)
	}
	oldUsers := s.users[tag]
	switch entry.typ {
	case "vless":
		updater, ok := in.(vlessUserUpdater)
		if !ok {
			return fmt.Errorf("meshbox: inbound %q does not support online user updates", tag)
		}
		vlessUsers := make([]option.VLESSUser, 0, len(users))
		seen := make(map[string]struct{}, len(users))
		for _, u := range users {
			for _, cred := range u.credentials() {
				if cred.UUID == "" {
					return fmt.Errorf("meshbox: vless user %q requires UUID", u.Key)
				}
				name := credentialName(u.Key, cred.ID)
				if _, dup := seen[name]; dup {
					return fmt.Errorf("meshbox: duplicate user key %q", name)
				}
				seen[name] = struct{}{}
				vlessUsers = append(vlessUsers, option.VLESSUser{Name: name, UUID: cred.UUID, Flow: cred.Flow})
			}
		}
		updater.UpdateUsers(vlessUsers)
		s.setUsersLocked(tag, cloneUsers(users))
		s.tracker.authRev.Add(1)
		s.closeRemovedCredentialsLocked(tag, entry.typ, oldUsers, users)
		return nil
	case "hysteria2":
		updater, ok := in.(hysteria2UserUpdater)
		if !ok {
			return fmt.Errorf("meshbox: inbound %q does not support online user updates", tag)
		}
		hyUsers := make([]option.Hysteria2User, 0, len(users))
		seen := make(map[string]struct{}, len(users))
		for _, u := range users {
			for _, cred := range u.credentials() {
				if cred.Password == "" {
					return fmt.Errorf("meshbox: hysteria2 user %q requires Password", u.Key)
				}
				name := credentialName(u.Key, cred.ID)
				if _, dup := seen[name]; dup {
					return fmt.Errorf("meshbox: duplicate user key %q", name)
				}
				seen[name] = struct{}{}
				hyUsers = append(hyUsers, option.Hysteria2User{Name: name, Password: cred.Password})
			}
		}
		updater.UpdateUsers(hyUsers)
		s.setUsersLocked(tag, cloneUsers(users))
		s.tracker.authRev.Add(1)
		s.closeRemovedCredentialsLocked(tag, entry.typ, oldUsers, users)
		return nil
	default:
		return fmt.Errorf("meshbox: inbound %q (%s) does not support user management", tag, entry.typ)
	}
}

func (s *Server) setUsersLocked(tag string, users []User) {
	if s.users == nil {
		s.users = make(map[string][]User)
	}
	s.users[tag] = users
	if len(users) == 0 {
		delete(s.userIndex, tag)
		return
	}
	if s.userIndex == nil {
		s.userIndex = make(map[string]map[string]struct{})
	}
	idx := make(map[string]struct{}, len(users))
	for _, u := range users {
		for _, cred := range u.credentials() {
			idx[credentialName(u.Key, cred.ID)] = struct{}{}
		}
	}
	s.userIndex[tag] = idx
}

func cloneUsers(users []User) []User {
	out := slices.Clone(users)
	for i := range out {
		out[i].Credentials = slices.Clone(out[i].Credentials)
	}
	return out
}

// Compare the effective authentication material even if the caller reuses
// the same slot and credential ID. Fields for other protocols are ignored.
func (s *Server) closeRemovedCredentialsLocked(tag, entryType string, oldUsers, newUsers []User) {
	still := make(map[string]Credential, len(newUsers))
	for _, u := range newUsers {
		for _, cred := range u.credentials() {
			still[credentialName(u.Key, cred.ID)] = cred
		}
	}
	var removed []string
	for _, u := range oldUsers {
		for _, cred := range u.credentials() {
			name := credentialName(u.Key, cred.ID)
			next, ok := still[name]
			if !ok || (entryType == "vless" && (next.UUID != cred.UUID || next.Flow != cred.Flow)) ||
				(entryType == "hysteria2" && next.Password != cred.Password) {
				removed = append(removed, name)
			}
		}
	}
	if len(removed) == 0 {
		return
	}
	for _, name := range removed {
		s.tracker.killUserOnInbound(tag, name)
	}
	if entryType != "hysteria2" {
		return
	}
	in, found := s.box.Inbound().Get(tag)
	if !found {
		return
	}
	h, ok := in.(hysteria2UserUpdater)
	if !ok {
		return
	}
	for _, name := range removed {
		h.CloseUserSessions(name)
	}
}

// AddAWGPeer adds or updates a peer on a running WireGuard/AmneziaWG endpoint.
func (s *Server) AddAWGPeer(tag string, peer AWGPeer) error {
	wgPeer, err := toOptionWGPeer(peer)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	mgr, err := s.awgManagerLocked(tag)
	if err != nil {
		return err
	}
	if err := mgr.AddPeer(wgPeer); err != nil {
		return err
	}
	cur := slices.Clone(s.awgPeer[tag])
	replaced := false
	for i := range cur {
		if cur[i].PublicKey == peer.PublicKey {
			cur[i] = peer
			replaced = true
			break
		}
	}
	if !replaced {
		cur = append(cur, peer)
	}
	s.setAWGPeersLocked(tag, cur)
	return nil
}

// RemoveAWGPeer removes a peer by base64 public key from a WireGuard/AmneziaWG endpoint.
func (s *Server) RemoveAWGPeer(tag string, publicKey string) error {
	if publicKey == "" {
		return errors.New("meshbox: publicKey is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	mgr, err := s.awgManagerLocked(tag)
	if err != nil {
		return err
	}
	if err := mgr.RemovePeer(publicKey); err != nil {
		return err
	}
	cur := slices.DeleteFunc(slices.Clone(s.awgPeer[tag]), func(p AWGPeer) bool {
		return p.PublicKey == publicKey
	})
	s.setAWGPeersLocked(tag, cur)
	return nil
}

// ReplaceAWGPeers replaces all peers on a WireGuard/AmneziaWG endpoint.
func (s *Server) ReplaceAWGPeers(tag string, peers []AWGPeer) error {
	wgPeers := make([]option.WireGuardPeer, 0, len(peers))
	for _, p := range peers {
		wp, err := toOptionWGPeer(p)
		if err != nil {
			return err
		}
		wgPeers = append(wgPeers, wp)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	mgr, err := s.awgManagerLocked(tag)
	if err != nil {
		return err
	}
	if err := mgr.ReplacePeers(wgPeers); err != nil {
		return err
	}
	s.setAWGPeersLocked(tag, slices.Clone(peers))
	return nil
}

func (s *Server) awgManagerLocked(tag string) (wireguardPeerManager, error) {
	if s.closed {
		return nil, errors.New("meshbox: server is closed")
	}
	entry, ok := s.entries[tag]
	if !ok || !entry.isEndpoint {
		return nil, fmt.Errorf("meshbox: unknown awg endpoint %q", tag)
	}
	ep, found := s.box.Endpoint().Get(tag)
	if !found {
		return nil, fmt.Errorf("meshbox: endpoint %q not registered", tag)
	}
	mgr, ok := ep.(wireguardPeerManager)
	if !ok {
		return nil, fmt.Errorf("meshbox: endpoint %q does not support online peer management", tag)
	}
	return mgr, nil
}

func (s *Server) setAWGPeersLocked(tag string, peers []AWGPeer) {
	peers = slices.Clone(peers)
	next := make(map[string]AWGPeer, len(peers))
	var owners []awgPrefixOwner
	var exact map[netip.Addr]awgPrefixOwner
	var users map[string]struct{}
	for i, p := range peers {
		peers[i].AllowedIPs = slices.Clone(p.AllowedIPs)
		next[p.PublicKey] = p
		for _, pfx := range p.AllowedIPs {
			masked := pfx.Masked()
			owner := awgPrefixOwner{prefix: masked, userKey: p.UserKey, peer: p.PublicKey}
			owners = append(owners, owner)
			if masked.IsSingleIP() {
				if exact == nil {
					exact = make(map[netip.Addr]awgPrefixOwner)
				}
				exact[masked.Addr()] = owner
			}
			if users == nil {
				users = make(map[string]struct{})
			}
			users[p.UserKey] = struct{}{}
		}
	}
	retired := make(map[string]bool)
	for _, old := range s.awgPeer[tag] {
		p, ok := next[old.PublicKey]
		if !ok || p.UserKey != old.UserKey || p.PreSharedKey != old.PreSharedKey || !slices.Equal(p.AllowedIPs, old.AllowedIPs) {
			retired[old.PublicKey] = true
		}
	}
	s.awgPeer[tag] = peers
	s.awgIPs[tag] = owners
	if len(exact) > 0 {
		if s.awgExact == nil {
			s.awgExact = make(map[string]map[netip.Addr]awgPrefixOwner)
		}
		s.awgExact[tag] = exact
	} else {
		delete(s.awgExact, tag)
	}
	if len(users) > 0 {
		if s.awgUsers == nil {
			s.awgUsers = make(map[string]map[string]struct{})
		}
		s.awgUsers[tag] = users
	} else {
		delete(s.awgUsers, tag)
	}
	s.tracker.authRev.Add(1)
	if len(retired) > 0 {
		s.tracker.killPeers(tag, retired)
	}
}

func toOptionWGPeer(p AWGPeer) (option.WireGuardPeer, error) {
	if p.PublicKey == "" {
		return option.WireGuardPeer{}, errors.New("meshbox: awg peer requires PublicKey")
	}
	if len(p.AllowedIPs) == 0 {
		return option.WireGuardPeer{}, errors.New("meshbox: awg peer requires AllowedIPs")
	}
	var addr string
	var port uint16
	if p.Endpoint != "" {
		sa := M.ParseSocksaddr(p.Endpoint)
		addr = sa.AddrString()
		port = sa.Port
	}
	return option.WireGuardPeer{
		Address:                     addr,
		Port:                        port,
		PublicKey:                   p.PublicKey,
		PreSharedKey:                p.PreSharedKey,
		AllowedIPs:                  slices.Clone(p.AllowedIPs),
		PersistentKeepaliveInterval: option.AWGRange(p.PersistentKeepalive),
		Reserved:                    slices.Clone(p.Reserved),
	}, nil
}

// Sessions returns currently active sessions grouped by user key.
func (s *Server) Sessions() map[string][]SessionInfo {
	return s.tracker.snapshot()
}

// KillSessions terminates all live TCP, UDP, and QUIC sessions belonging to userKey.
// Returns the number of killed sessions.
func (s *Server) KillSessions(userKey string) int {
	if userKey == "" {
		return 0
	}
	killed := s.tracker.killUser(userKey)
	s.mu.Lock()
	var hy []hysteria2UserUpdater
	for tag, entry := range s.entries {
		if !entry.isEndpoint && entry.typ == "hysteria2" {
			if in, ok := s.box.Inbound().Get(tag); ok {
				if h, ok := in.(hysteria2UserUpdater); ok {
					hy = append(hy, h)
				}
			}
		}
	}
	s.mu.Unlock()
	hyKilled := 0
	for _, h := range hy {
		hyKilled += h.CloseUserSessions(userKey)
	}
	if killed > 0 {
		return killed
	}
	return hyKilled
}

func resolveInboundPort(spec InboundSpec) (uint16, error) {
	switch s := spec.(type) {
	case VLESSRealityInbound:
		if s.ListenPort != 0 {
			return s.ListenPort, nil
		}
		addr := s.ListenAddr
		if addr == "" {
			addr = "0.0.0.0"
		}
		return pickFreeTCPPort(addr)
	case Hysteria2Inbound:
		if s.ListenPort != 0 {
			return s.ListenPort, nil
		}
		addr := s.ListenAddr
		if addr == "" {
			addr = "0.0.0.0"
		}
		return pickFreeUDPPort(addr)
	case AWGInbound:
		if s.ListenPort != 0 {
			return s.ListenPort, nil
		}
		return pickFreeUDPPort("127.0.0.1")
	default:
		return 0, nil
	}
}

func pickFreeTCPPort(host string) (uint16, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, fmt.Errorf("meshbox: pick tcp port: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return uint16(port), nil //nolint:gosec // port from net.TCPAddr
}

func pickFreeUDPPort(host string) (uint16, error) {
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, fmt.Errorf("meshbox: pick udp port: %w", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return uint16(port), nil //nolint:gosec // port from net.UDPAddr
}

// RoutingUpdate is one routing transaction on a running server (see
// ApplyRouting). Outbounds and rules are sing-box JSON objects.
type RoutingUpdate struct {
	// Outbounds are created and started first. Their tags must not exist yet:
	// a changed outbound is installed under a new tag and the old one is
	// named in Remove. A group (urltest) comes after its members.
	Outbounds []json.RawMessage
	// Rules, when not nil, replace the whole route rule list in one step. Rules
	// must reference only outbounds that exist after Outbounds were created,
	// and must keep the reject rules that guard the outbounds.
	Rules []json.RawMessage
	// Remove names the outbound tags to retire after the rules were swapped.
	// Live sessions routed through them are closed first. Groups come before
	// their members.
	Remove []string
}

type outboundManagerCtrl interface {
	StartOutbound(tag string) error
	Remove(tag string) error
}

type routeRulesReplacer interface {
	ReplaceRules(rules []option.Rule) error
}

// ApplyRouting applies u to the running server without restarting the box.
// Order: create and start the new outbounds, parse and validate the new rules
// and start them, swap the rules in one step, close the live sessions routed
// through the removed outbounds, then remove those outbounds. Any error before
// the swap rolls back the new outbounds and leaves the previous routing in
// force; an error while removing old outbounds is reported after the new
// routing is already in effect (the removal can be retried by the caller).
func (s *Server) ApplyRouting(u RoutingUpdate) error {
	s.routingMu.Lock()
	defer s.routingMu.Unlock()

	isClosed := func() bool {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		return closed
	}
	if isClosed() {
		return errors.New("meshbox: server is closed")
	}
	ctx := s.box.Context()
	outCtrl, ok := s.box.Outbound().(outboundManagerCtrl)
	if !ok {
		return errors.New("meshbox: outbound manager does not support online routing")
	}
	router := s.box.Router()
	ruleCtrl, ok := router.(routeRulesReplacer)
	if !ok && u.Rules != nil {
		return errors.New("meshbox: router does not support online rule replacement")
	}

	// Validate everything that has no side effect first.
	newTags := make(map[string]bool, len(u.Outbounds))
	parsed := make([]option.Outbound, 0, len(u.Outbounds))
	for _, raw := range u.Outbounds {
		o, err := ParseOutbound(ctx, raw)
		if err != nil {
			return fmt.Errorf("meshbox: parse outbound: %w", err)
		}
		if o.Tag == "" {
			return errors.New("meshbox: outbound tag is required")
		}
		if newTags[o.Tag] {
			return fmt.Errorf("meshbox: duplicate outbound tag %q", o.Tag)
		}
		if _, exists := s.box.Outbound().Outbound(o.Tag); exists {
			return fmt.Errorf("meshbox: outbound tag %q already exists", o.Tag)
		}
		newTags[o.Tag] = true
		parsed = append(parsed, o)
	}
	var rules []option.Rule
	if u.Rules != nil {
		rules = make([]option.Rule, 0, len(u.Rules))
		for _, raw := range u.Rules {
			r, err := sjson.UnmarshalExtendedContext[option.Rule](ctx, raw)
			if err != nil {
				return fmt.Errorf("meshbox: parse route rule: %w", err)
			}
			rules = append(rules, r)
		}
	}
	removed := make(map[string]struct{}, len(u.Remove))
	for _, tag := range u.Remove {
		if _, exists := s.box.Outbound().Outbound(tag); !exists {
			return fmt.Errorf("meshbox: unknown outbound %q", tag)
		}
		if _, dup := removed[tag]; dup {
			return fmt.Errorf("meshbox: duplicate removal of outbound %q", tag)
		}
		removed[tag] = struct{}{}
	}
	if len(removed) > 0 {
		if def := s.box.Outbound().Default(); def != nil {
			if _, drop := removed[def.Tag()]; drop {
				return fmt.Errorf("meshbox: cannot remove default outbound %q", def.Tag())
			}
		}
		for _, other := range s.box.Outbound().Outbounds() {
			if _, drop := removed[other.Tag()]; drop {
				continue
			}
			for _, dep := range other.Dependencies() {
				if _, drop := removed[dep]; drop {
					return fmt.Errorf("meshbox: outbound %q is still used by %q", dep, other.Tag())
				}
			}
		}
		if err := checkRemovedOutboundsReferenced(router, rules, removed); err != nil {
			return err
		}
	}

	// 1. Create and start the new outbounds outside s.mu so slow network
	// initialization never stalls session auth checks; roll back on failure.
	var created []string
	rollback := func() {
		for i := len(created) - 1; i >= 0; i-- {
			_ = outCtrl.Remove(created[i])
		}
	}
	for _, o := range parsed {
		if isClosed() {
			rollback()
			return errors.New("meshbox: server is closed")
		}
		logger := s.box.box.LogFactory().NewLogger(fmt.Sprintf("outbound/%s[%s]", o.Type, o.Tag))
		if err := s.box.Outbound().Create(ctx, router, logger, o.Tag, o.Type, o.Options); err != nil {
			rollback()
			return fmt.Errorf("meshbox: create outbound %q: %w", o.Tag, err)
		}
		created = append(created, o.Tag)
		if err := outCtrl.StartOutbound(o.Tag); err != nil {
			rollback()
			return fmt.Errorf("meshbox: start outbound %q: %w", o.Tag, err)
		}
		if len(removed) > 0 {
			if out, ok := s.box.Outbound().Outbound(o.Tag); ok {
				for _, dep := range out.Dependencies() {
					if _, drop := removed[dep]; drop {
						rollback()
						return fmt.Errorf("meshbox: outbound %q is still used by %q", dep, o.Tag)
					}
				}
			}
		}
	}

	// 2. Swap the rules in one step (validated and started by the router).
	if isClosed() {
		rollback()
		return errors.New("meshbox: server is closed")
	}
	if rules != nil {
		if err := ruleCtrl.ReplaceRules(rules); err != nil {
			rollback()
			return fmt.Errorf("meshbox: replace route rules: %w", err)
		}
	}

	// 3. Mark retired outbounds so in-flight routes cannot slip through, then
	// close the live sessions routed through them.
	if len(removed) > 0 {
		s.tracker.beginRetire(removed)
		defer s.tracker.endRetire(removed)
		s.tracker.killOutbounds(removed)
	}

	// 4. Remove the old outbounds, retrying those still referenced by a group
	// that is removed later in the pass.
	pending := slices.Clone(u.Remove)
	var lastErr error
	for len(pending) > 0 {
		var next []string
		for _, tag := range pending {
			if err := outCtrl.Remove(tag); err != nil {
				lastErr = err
				next = append(next, tag)
			}
		}
		if len(next) == len(pending) {
			return fmt.Errorf("meshbox: new routing applied, but removing outbounds failed: %w", lastErr)
		}
		pending = next
	}
	return nil
}

// SetOutboundDraining marks tag as draining (true) or lifts a previous mark
// (false), without affecting the outbound's lifecycle or its rules. While
// draining, new connections and sessions are never routed to tag: the router
// still resolves the tag (so a rule may keep naming it during the handoff),
// but every attempt is refused at session-admission time, same as a retiring
// outbound mid-ApplyRouting. Sessions already attributed to tag keep running
// until they finish on their own or CloseOutboundSessions closes them.
//
// This is the client-side half of the seat-handoff protocol from meshbox#3:
// mark draining, wait for WaitOutboundDrained (or CloseOutboundSessions once
// the bounded wait runs out), then ApplyRouting with tag in Remove.
func (s *Server) SetOutboundDraining(tag string, draining bool) error {
	if tag == "" {
		return errors.New("meshbox: outbound tag is required")
	}
	s.mu.Lock()
	closed := s.closed
	_, exists := s.box.Outbound().Outbound(tag)
	s.mu.Unlock()
	if closed {
		return errors.New("meshbox: server is closed")
	}
	if !exists {
		return fmt.Errorf("meshbox: unknown outbound %q", tag)
	}
	s.tracker.setDraining(tag, draining)
	return nil
}

// OutboundSessionCount returns the number of sessions currently attributed to
// tag: both fully established connections and in-flight dials, since a
// session is tracked from the moment the router selects its outbound (before
// the outbound dials out). It is the non-blocking counterpart of
// WaitOutboundDrained; zero means drain is confirmed right now.
func (s *Server) OutboundSessionCount(tag string) int {
	return s.tracker.countOutbound(tag)
}

// CloseOutboundSessions force-closes every session currently attributed to
// tag and returns how many were closed, regardless of any draining mark. Use
// it to satisfy the "existing ones ... closed on request" clause of meshbox#3
// once a bounded WaitOutboundDrained has run out.
func (s *Server) CloseOutboundSessions(tag string) int {
	if tag == "" {
		return 0
	}
	return s.tracker.killOutbounds(map[string]struct{}{tag: {}})
}

// WaitOutboundDrained blocks until tag has zero live sessions and no pending
// dials (see OutboundSessionCount), or until ctx is done, whichever comes
// first. When timeout > 0 it additionally bounds the wait on top of ctx. It
// returns (true, nil) once drained, (false, nil) if the bound was hit first,
// and a non-nil error if tag is not a currently known outbound.
func (s *Server) WaitOutboundDrained(ctx context.Context, tag string, timeout time.Duration) (bool, error) {
	if tag == "" {
		return false, errors.New("meshbox: outbound tag is required")
	}
	s.mu.Lock()
	_, exists := s.box.Outbound().Outbound(tag)
	s.mu.Unlock()
	if !exists {
		return false, fmt.Errorf("meshbox: unknown outbound %q", tag)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return s.tracker.waitOutboundDrained(ctx, tag), nil
}

func checkRemovedOutboundsReferenced(router any, rules []option.Rule, removed map[string]struct{}) error {
	if rules != nil {
		for i, r := range rules {
			if tag := ruleOutboundTagOption(r); tag != "" {
				if _, drop := removed[tag]; drop {
					return fmt.Errorf("meshbox: new rule[%d] still references removed outbound %q", i, tag)
				}
			}
		}
		return nil
	}
	rr, ok := router.(interface{ Rules() []adapter.Rule })
	if !ok {
		return errors.New("meshbox: router does not expose active rules; cannot verify outbound removal")
	}
	for i, r := range rr.Rules() {
		if tag := ruleOutboundTagAdapter(r); tag != "" {
			if _, drop := removed[tag]; drop {
				return fmt.Errorf("meshbox: rule[%d] still references removed outbound %q", i, tag)
			}
		}
	}
	return nil
}

func ruleOutboundTagOption(r option.Rule) string {
	var action option.RuleAction
	if r.Type == C.RuleTypeLogical {
		action = r.LogicalOptions.RuleAction
	} else {
		action = r.DefaultOptions.RuleAction
	}
	switch action.Action {
	case "", C.RuleActionTypeRoute:
		return action.RouteOptions.Outbound
	case C.RuleActionTypeBypass:
		return action.BypassOptions.Outbound
	default:
		return ""
	}
}

func ruleOutboundTagAdapter(r adapter.Rule) string {
	switch action := r.Action().(type) {
	case *R.RuleActionRoute:
		return action.Outbound
	case *R.RuleActionBypass:
		return action.Outbound
	default:
		return ""
	}
}
