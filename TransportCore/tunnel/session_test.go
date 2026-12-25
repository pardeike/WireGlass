package tunnel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func testKeypair(t *testing.T) (private, public []byte) {
	t.Helper()
	private = make([]byte, 32)
	if _, err := rand.Read(private); err != nil {
		t.Fatal(err)
	}
	public, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

// A peer on the loopback interface that echoes UDP datagrams sent to 10.9.0.1:7000.
func startEchoPeer(t *testing.T, private, clientPublic []byte) int {
	t.Helper()
	tunDevice, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	peer := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(peer.Close)
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.9.0.2/32\n",
		hex.EncodeToString(private), port, hex.EncodeToString(clientPublic))
	if err := peer.IpcSetOperation(strings.NewReader(uapi)); err != nil {
		t.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		t.Fatal(err)
	}
	echo, err := stack.ListenUDP(&net.UDPAddr{IP: net.IPv4(10, 9, 0, 1), Port: 7000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		buffer := make([]byte, 64)
		for {
			count, from, err := echo.ReadFrom(buffer)
			if err != nil {
				return
			}
			echo.WriteTo(buffer[:count], from)
		}
	}()
	return port
}

// A relay between the session and its peer that can drop every packet, as a reclaimed socket does.
type lossyRelay struct {
	socket  *net.UDPConn
	peer    *net.UDPAddr
	mutex   sync.Mutex
	client  *net.UDPAddr
	drop    bool
	dropped int
}

func startLossyRelay(t *testing.T, peerPort int) *lossyRelay {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	relay := &lossyRelay{socket: socket, peer: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: peerPort}}
	go func() {
		buffer := make([]byte, 2048)
		for {
			count, from, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			relay.mutex.Lock()
			to := relay.peer
			if from.Port == relay.peer.Port {
				to = relay.client
			} else {
				relay.client = from
			}
			drop := relay.drop
			if drop {
				relay.dropped++
			}
			relay.mutex.Unlock()
			if !drop && to != nil {
				socket.WriteToUDP(buffer[:count], to)
			}
		}
	}()
	return relay
}

func (relay *lossyRelay) setDrop(drop bool) {
	relay.mutex.Lock()
	relay.drop = drop
	relay.mutex.Unlock()
}

func (relay *lossyRelay) droppedPackets() int {
	relay.mutex.Lock()
	defer relay.mutex.Unlock()
	return relay.dropped
}

// The parked session case. The keys expired during a suspension, and the thawed app's first
// packet spent wireguard-go's one initiation per 5 s on a socket that reaches nobody. A rebind
// with an explicit initiation then stays silent. A renewal handshakes at once, and the waiting
// packet and the connection continue.
func TestRenewRecoversExpiredKeysWithAWaitingPacketAtOnce(t *testing.T) {
	peerPrivate, peerPublic := testKeypair(t)
	clientPrivate, clientPublic := testKeypair(t)
	relay := startLossyRelay(t, startEchoPeer(t, peerPrivate, clientPublic))
	session, err := Start([]byte(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.1/32\nEndpoint = 127.0.0.1:%d\n",
		base64.StdEncoding.EncodeToString(clientPrivate), base64.StdEncoding.EncodeToString(peerPublic), relay.socket.LocalAddr().(*net.UDPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Close)
	connection, err := session.PacketConnection(netip.MustParseAddr("10.9.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	remote := &net.UDPAddr{IP: net.IPv4(10, 9, 0, 1), Port: 7000}
	send := func(message string) {
		t.Helper()
		if _, err := connection.WriteTo([]byte(message), remote); err != nil {
			t.Fatal(err)
		}
	}
	receive := func(within time.Duration) string {
		connection.SetReadDeadline(time.Now().Add(within))
		buffer := make([]byte, 64)
		count, _, err := connection.ReadFrom(buffer)
		if err != nil {
			return ""
		}
		return string(buffer[:count])
	}
	send("before")
	if got := receive(3 * time.Second); got != "before" {
		t.Fatalf("no echo before the suspension: %q", got)
	}
	// The suspension: the keys are gone, and the first packet's initiation reaches nobody.
	session.device.LookupPeer(session.peerKey).ExpireCurrentKeypairs()
	relay.setDrop(true)
	send("waiting")
	for deadline := time.Now().Add(3 * time.Second); relay.droppedPackets() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the waiting packet sent no initiation")
		}
		time.Sleep(5 * time.Millisecond)
	}
	relay.setDrop(false)
	// The old return path: a new socket and an explicit initiation, which the 5 s limit drops.
	if err := session.Rebind(); err != nil {
		t.Fatal(err)
	}
	if err := session.Initiate(); err != nil {
		t.Fatal(err)
	}
	if got := receive(time.Second); got != "" {
		t.Fatalf("a rebind recovered expired keys within a second: %q", got)
	}
	begun := time.Now()
	if err := session.Renew(); err != nil {
		t.Fatal(err)
	}
	if got := receive(2 * time.Second); got != "waiting" {
		t.Fatalf("the waiting packet did not arrive after the renewal: %q", got)
	}
	t.Logf("the waiting packet's echo arrived %v after the renewal", time.Since(begun))
	// Again within 5 s of that initiation: the limit must not hold the next renewal either.
	// The peer itself accepts one initiation per 20 ms, so the test stays clear of that.
	time.Sleep(50 * time.Millisecond)
	if err := session.Renew(); err != nil {
		t.Fatal(err)
	}
	send("after")
	if got := receive(2 * time.Second); got != "after" {
		t.Fatalf("the connection did not continue after a second renewal: %q", got)
	}
}

// The home got a new address while the session was parked. The first renewal looks it up, and the
// next one reaches the peer. The connection continues.
func TestRenewFindsAPeerWhoseAddressChanged(t *testing.T) {
	peerPrivate, peerPublic := testKeypair(t)
	clientPrivate, clientPublic := testKeypair(t)
	endpoint := fmt.Sprintf("127.0.0.1:%d", startEchoPeer(t, peerPrivate, clientPublic))
	session, err := Start([]byte(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.1/32\nEndpoint = %s\n",
		base64.StdEncoding.EncodeToString(clientPrivate), base64.StdEncoding.EncodeToString(peerPublic), endpoint)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Close)
	connection, err := session.PacketConnection(netip.MustParseAddr("10.9.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	nobody, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer nobody.Close()
	if err := session.device.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n",
		hex.EncodeToString(peerPublic), nobody.LocalAddr())); err != nil {
		t.Fatal(err)
	}
	if err := session.Renew(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		configuration, err := session.device.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(configuration, "endpoint="+endpoint+"\n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the renewal did not look the peer's address up again")
		}
	}
	// If the lookup was faster than the first initiation, that initiation already went to the peer.
	// The peer accepts one initiation per 20 ms, so the test stays clear of that.
	time.Sleep(50 * time.Millisecond)
	if err := session.Renew(); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.WriteTo([]byte("after"), &net.UDPAddr{IP: net.IPv4(10, 9, 0, 1), Port: 7000}); err != nil {
		t.Fatal(err)
	}
	connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 64)
	if count, _, err := connection.ReadFrom(buffer); err != nil || string(buffer[:count]) != "after" {
		t.Fatalf("no traffic to the new address: %q %v", buffer[:count], err)
	}
}
