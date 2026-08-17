package wgconfig

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestParseAndUAPINeverStringifiesSecretInErrors(t *testing.T) {
	privateKey := key(1)
	publicKey := key(2)
	payload := []byte(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.8.0.2/32
DNS = 192.168.1.1
MTU = 1420

[Peer]
PublicKey = %s
AllowedIPs = 192.168.1.0/24
Endpoint = home.example.test:51820
PersistentKeepalive = 25
`, privateKey, publicKey))

	config, err := Parse(payload)
	if err != nil {
		t.Fatal(err)
	}
	defer config.ClearSecrets()
	if got := config.LocalAddresses[0].String(); got != "10.8.0.2" {
		t.Fatalf("unexpected local address %q", got)
	}
	if config.MTU != 1420 || config.Keepalive != 25 {
		t.Fatalf("unexpected runtime values: MTU=%d keepalive=%d", config.MTU, config.Keepalive)
	}
	uapi := config.UAPI()
	defer clear(uapi)
	if !strings.Contains(string(uapi), "allowed_ip=192.168.1.0/24") {
		t.Fatal("UAPI did not contain the allowed route")
	}

	broken := []byte(strings.Replace(string(payload), privateKey, "secret-value-that-must-not-echo", 1))
	_, err = Parse(broken)
	if err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("unsafe or missing error: %v", err)
	}
}

func TestParseRejectsDuplicateFields(t *testing.T) {
	payload := []byte("[Interface]\nAddress = 10.0.0.2/32\nAddress = 10.0.0.3/32\n")
	_, err := Parse(payload)
	if err == nil || !strings.Contains(err.Error(), "duplicate field") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseRejectsUnsupportedFieldsAndDuplicateSections(t *testing.T) {
	unsupported := validConfiguration() + "\nPostUp = unsafe-command\n"
	if _, err := Parse([]byte(unsupported)); err == nil || !strings.Contains(err.Error(), "unsupported field") {
		t.Fatalf("unexpected unsupported-field error: %v", err)
	}

	duplicate := validConfiguration() + "\n[Peer]\n"
	if _, err := Parse([]byte(duplicate)); err == nil || !strings.Contains(err.Error(), "duplicate section") {
		t.Fatalf("unexpected duplicate-section error: %v", err)
	}
}

func TestParseRejectsOversizedAndInvalidText(t *testing.T) {
	if _, err := Parse(make([]byte, maximumPayloadSize+1)); err == nil {
		t.Fatal("oversized configuration was accepted")
	}
	if _, err := Parse([]byte{0xff}); err == nil {
		t.Fatal("invalid UTF-8 configuration was accepted")
	}
}

func TestResolveEndpointConvertsHostnameForWireGuardUAPI(t *testing.T) {
	config := &Config{Endpoint: "home.example.test:51820"}
	resolver := fakeResolver{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.7")}}
	if err := config.resolveEndpoint(context.Background(), resolver); err != nil {
		t.Fatal(err)
	}
	if config.Endpoint != "203.0.113.7:51820" {
		t.Fatalf("unexpected resolved endpoint %q", config.Endpoint)
	}
	uapi := string(config.UAPI())
	if strings.Contains(uapi, "home.example.test") || !strings.Contains(uapi, "endpoint=203.0.113.7:51820") {
		t.Fatalf("UAPI contains the wrong endpoint: %q", uapi)
	}
}

func TestResolveEndpointKeepsNumericIPv6WithoutDNS(t *testing.T) {
	config := &Config{Endpoint: "[2001:db8::7]:51820"}
	resolver := fakeResolver{err: errors.New("resolver must not be called")}
	if err := config.resolveEndpoint(context.Background(), resolver); err != nil {
		t.Fatal(err)
	}
	if config.Endpoint != "[2001:db8::7]:51820" {
		t.Fatalf("unexpected numeric endpoint %q", config.Endpoint)
	}
}

func TestResolveEndpointDoesNotEchoHostnameInErrors(t *testing.T) {
	config := &Config{Endpoint: "private-name.example.test:51820"}
	err := config.resolveEndpoint(context.Background(), fakeResolver{err: errors.New("lookup failed")})
	if err == nil || strings.Contains(err.Error(), "private-name") {
		t.Fatalf("unsafe or missing endpoint error: %v", err)
	}
}

type fakeResolver struct {
	addresses []netip.Addr
	err       error
}

func (resolver fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return resolver.addresses, resolver.err
}

func key(seed byte) string {
	return base64.StdEncoding.EncodeToString(bytesOf(seed, 32))
}

func validConfiguration() string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.8.0.2/32

[Peer]
PublicKey = %s
AllowedIPs = 192.168.1.0/24
Endpoint = home.example.test:51820
`, key(1), key(2))
}

func bytesOf(value byte, count int) []byte {
	result := make([]byte, count)
	for index := range result {
		result[index] = value
	}
	return result
}
