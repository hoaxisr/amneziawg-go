/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device_test

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"

	"golang.org/x/crypto/curve25519"
)

// TestEndpointResolver proves the endpoint resolver contract end to end over
// real localhost UDP sockets and real Noise handshakes, with junk packets
// enabled on the client:
//
//  1. A peer without a configured endpoint completes a handshake purely from
//     resolver candidates, converging on the live server even when a dead
//     address is ordered first (fan-out racing, not first-address-only).
//  2. After the server moves to a new port, the next handshake picks up the
//     changed candidate list from the resolver and re-converges.
func TestEndpointResolver(t *testing.T) {
	serverPrivate, serverPublic := generateTestKeyPair(t)
	clientPrivate, clientPublic := generateTestKeyPair(t)

	server, _ := startTestDevice(t, "server", serverPrivate, clientPublic, "10.0.0.2/32", "")
	serverPort := devicePort(t, server)

	deadConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer deadConn.Close()
	deadAddr := netip.MustParseAddrPort(deadConn.LocalAddr().String())

	// Junk packets share the handshake batch, so this also covers the AWG
	// obfuscation path being fanned out together with the initiation.
	client, clientTUN := startTestDevice(t, "client", clientPrivate, serverPublic, "10.0.0.1/32",
		"jc=3\njmin=50\njmax=100")
	defer client.Close()

	var candidates atomic.Pointer[[]netip.AddrPort]
	setCandidates := func(addrs ...netip.AddrPort) {
		candidates.Store(&addrs)
	}
	setCandidates(deadAddr, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), serverPort))

	var serverKey device.NoisePublicKey
	if err = serverKey.FromHex(serverPublic); err != nil {
		t.Fatal(err)
	}
	peer := client.LookupPeer(serverKey)
	if peer == nil {
		t.Fatal("missing server peer on client device")
	}
	peer.SetEndpointResolver(func() ([]conn.Endpoint, error) {
		var endpoints []conn.Endpoint
		for _, addrPort := range *candidates.Load() {
			endpoint, parseErr := client.Bind().ParseEndpoint(addrPort.String())
			if parseErr != nil {
				return nil, parseErr
			}
			endpoints = append(endpoints, endpoint)
		}
		return endpoints, nil
	})

	clientTUN.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"))
	waitForEndpoint(t, client, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), serverPort))

	server.Close()
	server, _ = startTestDevice(t, "server", serverPrivate, clientPublic, "10.0.0.1/32", "")
	defer server.Close()
	movedPort := devicePort(t, server)
	setCandidates(deadAddr, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), movedPort))

	peer.ExpireCurrentKeypairs()
	clientTUN.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"))
	waitForEndpoint(t, client, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), movedPort))
}

func generateTestKeyPair(t *testing.T) (privateHex string, publicHex string) {
	var privateKey [32]byte
	if _, err := rand.Read(privateKey[:]); err != nil {
		t.Fatal(err)
	}
	privateKey[0] &= 248
	privateKey[31] = (privateKey[31] & 127) | 64
	publicKey, err := curve25519.X25519(privateKey[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(privateKey[:]), hex.EncodeToString(publicKey)
}

func startTestDevice(t *testing.T, name string, privateHex string, peerPublicHex string, peerAllowedIP string, extraConfig string) (*device.Device, *tuntest.ChannelTUN) {
	tunDevice := tuntest.NewChannelTUN()
	wgDevice := device.NewDevice(tunDevice.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, name+": "))
	config := "private_key=" + privateHex
	if extraConfig != "" {
		config += "\n" + extraConfig
	}
	config += "\npublic_key=" + peerPublicHex +
		"\nallowed_ip=" + peerAllowedIP
	if err := wgDevice.IpcSet(config); err != nil {
		t.Fatal(err)
	}
	if err := wgDevice.Up(); err != nil {
		t.Fatal(err)
	}
	return wgDevice, tunDevice
}

func devicePort(t *testing.T, wgDevice *device.Device) uint16 {
	config, err := wgDevice.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(config, "\n") {
		value, isPort := strings.CutPrefix(line, "listen_port=")
		if !isPort {
			continue
		}
		port, portErr := netip.ParseAddrPort("127.0.0.1:" + value)
		if portErr != nil {
			t.Fatal(portErr)
		}
		return port.Port()
	}
	t.Fatal("missing listen_port in device config")
	return 0
}

func waitForEndpoint(t *testing.T, wgDevice *device.Device, expected netip.AddrPort) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		config, err := wgDevice.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		var endpoint, handshakeSec string
		for _, line := range strings.Split(config, "\n") {
			if value, isEndpoint := strings.CutPrefix(line, "endpoint="); isEndpoint {
				endpoint = value
			}
			if value, isHandshake := strings.CutPrefix(line, "last_handshake_time_sec="); isHandshake {
				handshakeSec = value
			}
		}
		if endpoint == expected.String() && handshakeSec != "" && handshakeSec != "0" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for endpoint to converge on ", expected)
}
