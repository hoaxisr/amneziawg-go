/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"testing"
	"time"
)

func onlyPeer(tb testing.TB, device *Device) *Peer {
	tb.Helper()
	device.peers.RLock()
	defer device.peers.RUnlock()
	if len(device.peers.keyMap) != 1 {
		tb.Fatalf("expected exactly one peer, got %d", len(device.peers.keyMap))
	}
	for _, peer := range device.peers.keyMap {
		return peer
	}
	return nil
}

// TestContentPaddedKeepaliveIsNotData checks that a keepalive grown by
// ContentPaddingAddition is still recognized as a keepalive. Counting it as a
// data packet arms the receiver's own keepalive timer, whose keepalive is
// padded in turn, so both ends bounce keepalives at each other forever on an
// otherwise idle tunnel.
func TestContentPaddedKeepaliveIsNotData(t *testing.T) {
	pair := genTestPair(t, true, "content_padding_addition", "40-40")

	// Bring up a session; the ping itself is data, so it legitimately arms the
	// keepalive timer we are about to observe.
	pair.Send(t, Ping, nil)

	receiver := onlyPeer(t, pair[1].dev)
	receiver.timers.sendKeepalive.DelSync()
	receiver.timers.needAnotherKeepalive.Store(false)
	if receiver.timers.sendKeepalive.IsPending() {
		t.Fatal("failed to clear the keepalive timer before the test")
	}

	rxBefore := receiver.rxBytes.Load()
	pair[0].dev.SendKeepalivesToPeersWithCurrentKeypair()

	deadline := time.Now().Add(2 * time.Second)
	for receiver.rxBytes.Load() == rxBefore {
		if time.Now().After(deadline) {
			t.Fatal("keepalive was never received")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if receiver.timers.sendKeepalive.IsPending() {
		t.Fatal("content-padded keepalive was treated as a data packet")
	}
}
