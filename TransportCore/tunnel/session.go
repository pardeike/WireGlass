package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/pardeike/wireglass/transport/wgconfig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type Session struct {
	device         *device.Device
	netstack       *netstack.Net
	localAddresses []netip.Addr
	peerKey        device.NoisePublicKey
	endpoint       string // host and port as configured, before the lookup

	closeOnce sync.Once
}

type Status struct {
	Running            bool   `json:"running"`
	HandshakeCompleted bool   `json:"handshakeCompleted"`
	LastHandshakeUnix  int64  `json:"lastHandshakeUnix,omitempty"`
	ReceivedBytes      uint64 `json:"receivedBytes"`
	TransmittedBytes   uint64 `json:"transmittedBytes"`
}

func Start(payload []byte) (*Session, error) {
	config, err := wgconfig.Parse(payload)
	clear(payload)
	if err != nil {
		return nil, errors.New("WireGuard configuration rejected")
	}
	defer config.ClearSecrets()
	endpoint := config.Endpoint
	resolutionContext, cancelResolution := context.WithTimeout(context.Background(), 10*time.Second)
	resolveError := config.ResolveEndpoint(resolutionContext)
	cancelResolution()
	if resolveError != nil {
		return nil, errors.New("WireGuard endpoint hostname could not be resolved")
	}

	tunDevice, privateNet, err := netstack.CreateNetTUN(
		config.LocalAddresses,
		config.DNSServers,
		config.MTU,
	)
	if err != nil {
		return nil, errors.New("userspace network stack could not start")
	}

	wireGuardDevice := device.NewDevice(
		tunDevice,
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, ""),
	)
	uapi := config.UAPI()
	setError := wireGuardDevice.IpcSetOperation(bytes.NewReader(uapi))
	clear(uapi)
	if setError != nil {
		wireGuardDevice.Close()
		return nil, errors.New("WireGuard device rejected its configuration")
	}
	if err := wireGuardDevice.Up(); err != nil {
		wireGuardDevice.Close()
		return nil, errors.New("WireGuard UDP transport could not start")
	}

	return &Session{
		device:         wireGuardDevice,
		netstack:       privateNet,
		localAddresses: append([]netip.Addr(nil), config.LocalAddresses...),
		peerKey:        device.NoisePublicKey(config.PeerPublicKey),
		endpoint:       endpoint,
	}, nil
}

// Initiate sends a handshake initiation to the peer now. WireGuard otherwise waits for the
// first packet to send, and repeats a lost initiation only after 5 s; a caller that initiates
// at start can bound the wait and replace the device if no response arrives.
func (session *Session) Initiate() error {
	peer := session.device.LookupPeer(session.peerKey)
	if peer == nil {
		return errors.New("WireGuard peer is not configured")
	}
	return peer.SendHandshakeInitiation(false)
}

// Rebind replaces the device's UDP socket and sends a keepalive with the current keypair.
// iOS may reclaim a suspended app's sockets. A rebound device keeps its peer session, so
// traffic resumes without a new handshake while the keypair is valid, and the peer learns a
// changed endpoint from the first authenticated packet.
func (session *Session) Rebind() error {
	if err := session.device.BindUpdate(); err != nil {
		return errors.New("WireGuard UDP transport could not be replaced")
	}
	session.device.SendKeepalivesToPeersWithCurrentKeypair()
	return nil
}

// Renew replaces the device's UDP socket, drops the session keys and sends a handshake
// initiation now. Use it after a suspension that outlived the keys (REJECT_AFTER_TIME, 180 s).
// The thawed app's first packets have usually spent wireguard-go's one initiation per 5 s on
// the socket iOS reclaimed. ExpireCurrentKeypairs clears that limit. The device and its
// netstack stay, so connections through the tunnel continue after the handshake.
// The peer's address can have changed since Start. Renew looks its host name up again meanwhile,
// and the next renewal goes to the new address.
func (session *Session) Renew() error {
	if err := session.device.BindUpdate(); err != nil {
		return errors.New("WireGuard UDP transport could not be replaced")
	}
	peer := session.device.LookupPeer(session.peerKey)
	if peer == nil {
		return errors.New("WireGuard peer is not configured")
	}
	peer.ExpireCurrentKeypairs()
	go session.refreshEndpoint()
	return peer.SendHandshakeInitiation(false)
}

// refreshEndpoint sends to the current address of the peer's configured host name. A failed lookup
// or a closed device changes nothing.
func (session *Session) refreshEndpoint() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	config := wgconfig.Config{Endpoint: session.endpoint}
	if config.ResolveEndpoint(ctx) != nil {
		return
	}
	_ = session.device.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n",
		hex.EncodeToString(session.peerKey[:]), config.Endpoint))
}

func (session *Session) Close() {
	session.closeOnce.Do(func() {
		session.device.Close()
	})
}

func (session *Session) Status() (Status, error) {
	status := Status{Running: true}
	writer := statusWriter{status: &status}
	if err := session.device.IpcGetOperation(&writer); err != nil {
		return Status{}, errors.New("WireGuard status unavailable")
	}
	status.HandshakeCompleted = status.LastHandshakeUnix > 0
	return status, nil
}

func (session *Session) Resolve(address string) (netip.Addr, error) {
	if parsed, err := netip.ParseAddr(address); err == nil {
		return parsed, nil
	}
	results, err := session.netstack.LookupHost(address)
	if err != nil || len(results) == 0 {
		return netip.Addr{}, errors.New("host could not be resolved through the private stack")
	}
	for _, result := range results {
		if parsed, err := netip.ParseAddr(result); err == nil {
			return parsed, nil
		}
	}
	return netip.Addr{}, errors.New("host resolution returned no usable address")
}

func (session *Session) PacketConnection(remote netip.Addr) (net.PacketConn, error) {
	var local netip.Addr
	for _, candidate := range session.localAddresses {
		if candidate.Is4() == remote.Is4() {
			local = candidate
			break
		}
	}
	if !local.IsValid() {
		return nil, errors.New("the tunnel has no address matching the host")
	}
	return session.netstack.ListenUDP(&net.UDPAddr{IP: local.AsSlice(), Port: 0})
}

// DialContext opens a TCP connection inside this session's userspace tunnel.
func (session *Session) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return session.netstack.DialContext(ctx, network, address)
}

type statusWriter struct {
	status *Status
}

func (writer *statusWriter) Write(payload []byte) (int, error) {
	length := len(payload)
	defer clear(payload)
	for len(payload) > 0 {
		line, remaining, _ := bytes.Cut(payload, []byte{'\n'})
		payload = remaining
		key, value, found := bytes.Cut(line, []byte{'='})
		if !found {
			continue
		}
		switch {
		case bytes.Equal(key, []byte("last_handshake_time_sec")):
			writer.status.LastHandshakeUnix, _ = strconv.ParseInt(string(value), 10, 64)
		case bytes.Equal(key, []byte("rx_bytes")):
			writer.status.ReceivedBytes, _ = strconv.ParseUint(string(value), 10, 64)
		case bytes.Equal(key, []byte("tx_bytes")):
			writer.status.TransmittedBytes, _ = strconv.ParseUint(string(value), 10, 64)
		}
	}
	return length, nil
}

var _ io.Writer = (*statusWriter)(nil)

func (status Status) HandshakeAge(now time.Time) time.Duration {
	if status.LastHandshakeUnix == 0 {
		return 0
	}
	return now.Sub(time.Unix(status.LastHandshakeUnix, 0))
}
