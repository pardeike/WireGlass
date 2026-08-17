package wgconfig

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maximumPayloadSize = 32 * 1024
	defaultMTU         = 1280
	maxMTU             = 1420
)

var allowedFields = map[string]map[string]bool{
	"interface": {
		"privatekey": true,
		"address":    true,
		"dns":        true,
		"mtu":        true,
	},
	"peer": {
		"publickey":           true,
		"presharedkey":        true,
		"allowedips":          true,
		"endpoint":            true,
		"persistentkeepalive": true,
	},
}

type Config struct {
	LocalAddresses []netip.Addr
	DNSServers     []netip.Addr
	MTU            int
	PrivateKey     [32]byte
	PeerPublicKey  [32]byte
	PresharedKey   *[32]byte
	AllowedIPs     []netip.Prefix
	Endpoint       string
	Keepalive      uint16
}

type endpointResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

func Parse(payload []byte) (*Config, error) {
	if len(payload) > maximumPayloadSize {
		return nil, errors.New("configuration is too large")
	}
	if bytes.IndexByte(payload, 0) >= 0 || !utf8.Valid(payload) {
		return nil, errors.New("configuration is not valid text")
	}
	config := &Config{MTU: defaultMTU}
	fields := make(map[string]string)
	seenSections := make(map[string]bool)
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(payload))
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if _, supported := allowedFields[section]; !supported {
				return nil, fmt.Errorf("unsupported section on line %d", lineNumber)
			}
			if seenSections[section] {
				return nil, fmt.Errorf("duplicate section on line %d", lineNumber)
			}
			seenSections[section] = true
			continue
		}
		separator := strings.IndexByte(line, '=')
		if separator < 1 || section == "" {
			return nil, fmt.Errorf("invalid syntax on line %d", lineNumber)
		}
		field := strings.ToLower(strings.TrimSpace(line[:separator]))
		if !allowedFields[section][field] {
			return nil, fmt.Errorf("unsupported field on line %d", lineNumber)
		}
		key := section + "." + field
		if _, duplicate := fields[key]; duplicate {
			return nil, fmt.Errorf("duplicate field on line %d", lineNumber)
		}
		fields[key] = strings.TrimSpace(line[separator+1:])
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("configuration read failed")
	}

	if err := decodeKey(fields["interface.privatekey"], &config.PrivateKey); err != nil {
		return nil, errors.New("invalid PrivateKey")
	}
	if err := decodeKey(fields["peer.publickey"], &config.PeerPublicKey); err != nil {
		return nil, errors.New("invalid PublicKey")
	}
	if value := fields["peer.presharedkey"]; value != "" {
		key := new([32]byte)
		if err := decodeKey(value, key); err != nil {
			return nil, errors.New("invalid PresharedKey")
		}
		config.PresharedKey = key
	}

	addresses, err := parsePrefixes(fields["interface.address"])
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("invalid Address")
	}
	for _, prefix := range addresses {
		config.LocalAddresses = append(config.LocalAddresses, prefix.Addr())
	}

	allowed, err := parsePrefixes(fields["peer.allowedips"])
	if err != nil || len(allowed) == 0 {
		return nil, errors.New("invalid AllowedIPs")
	}
	config.AllowedIPs = allowed

	endpoint := fields["peer.endpoint"]
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return nil, errors.New("invalid Endpoint")
	}
	config.Endpoint = endpoint

	for _, server := range splitList(fields["interface.dns"]) {
		if address, err := netip.ParseAddr(server); err == nil {
			config.DNSServers = append(config.DNSServers, address)
		}
	}
	if value := fields["interface.mtu"]; value != "" {
		mtu, err := strconv.Atoi(value)
		if err != nil || mtu < defaultMTU {
			return nil, errors.New("invalid MTU")
		}
		config.MTU = min(mtu, maxMTU)
	}
	if value := fields["peer.persistentkeepalive"]; value != "" {
		keepalive, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return nil, errors.New("invalid PersistentKeepalive")
		}
		config.Keepalive = uint16(keepalive)
	}
	return config, nil
}

func (config *Config) UAPI() []byte {
	var output bytes.Buffer
	output.WriteString("private_key=")
	writeHex(&output, config.PrivateKey[:])
	output.WriteString("\nreplace_peers=true\npublic_key=")
	writeHex(&output, config.PeerPublicKey[:])
	output.WriteByte('\n')
	if config.PresharedKey != nil {
		output.WriteString("preshared_key=")
		writeHex(&output, config.PresharedKey[:])
		output.WriteByte('\n')
	}
	output.WriteString("endpoint=")
	output.WriteString(config.Endpoint)
	output.WriteString("\nreplace_allowed_ips=true\n")
	for _, prefix := range config.AllowedIPs {
		output.WriteString("allowed_ip=")
		output.WriteString(prefix.String())
		output.WriteByte('\n')
	}
	if config.Keepalive > 0 {
		fmt.Fprintf(&output, "persistent_keepalive_interval=%d\n", config.Keepalive)
	}
	return output.Bytes()
}

// ResolveEndpoint converts wg-quick's hostname-capable endpoint into the numeric
// address required by wireguard-go's UAPI. Resolution deliberately uses the
// system network rather than the private netstack because this is the outer
// WireGuard transport address.
func (config *Config) ResolveEndpoint(ctx context.Context) error {
	return config.resolveEndpoint(ctx, net.DefaultResolver)
}

func (config *Config) resolveEndpoint(ctx context.Context, resolver endpointResolver) error {
	host, portText, err := net.SplitHostPort(config.Endpoint)
	if err != nil {
		return errors.New("invalid endpoint")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid endpoint")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		config.Endpoint = netip.AddrPortFrom(address.Unmap(), uint16(port)).String()
		return nil
	}

	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return errors.New("endpoint hostname could not be resolved")
	}
	for _, address := range addresses {
		if !address.IsValid() || address.IsUnspecified() {
			continue
		}
		config.Endpoint = netip.AddrPortFrom(address.Unmap(), uint16(port)).String()
		return nil
	}
	return errors.New("endpoint hostname returned no usable address")
}

func (config *Config) ClearSecrets() {
	clear(config.PrivateKey[:])
	clear(config.PeerPublicKey[:])
	if config.PresharedKey != nil {
		clear(config.PresharedKey[:])
	}
}

func decodeKey(value string, destination *[32]byte) error {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != len(destination) {
		clear(decoded)
		return errors.New("invalid key")
	}
	copy(destination[:], decoded)
	clear(decoded)
	return nil
}

func parsePrefixes(value string) ([]netip.Prefix, error) {
	items := splitList(value)
	result := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, err
		}
		result = append(result, prefix)
	}
	return result, nil
}

func splitList(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func writeHex(output *bytes.Buffer, value []byte) {
	encoded := make([]byte, hex.EncodedLen(len(value)))
	hex.Encode(encoded, value)
	output.Write(encoded)
	clear(encoded)
}
