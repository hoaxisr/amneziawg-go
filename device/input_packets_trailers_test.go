/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import "testing"

// TestMaxContentPaddingCoversRandomTrailers pins the buffer reservation
// InputPackets makes for the tail RoutineEncryption appends later. AWG 3.1
// added a third source of that tail — the peer's random trailer, bounded by the
// peer's udp window — on top of ContentPaddingAddition and the PaddingMultiple
// alignment. Reserving only PaddingMultiple lets an injected packet run past
// the fixed message buffer once the window has grown to the MTU.
func TestMaxContentPaddingCoversRandomTrailers(t *testing.T) {
	pair := genTestPair(t, true, "random_trailers", "true")
	dev := pair[0].dev
	peer := onlyPeer(t, dev)

	const window = 1420
	peer.udpWindow.Store(window)

	if got := dev.maxContentPadding(peer); got < window {
		t.Fatalf("maxContentPadding = %d, want >= udp window %d", got, window)
	}
}

// TestMaxContentPaddingWithoutRandomTrailers keeps the pre-3.1 reservation
// intact: with trailers off the only tail is the PaddingMultiple alignment, and
// over-reserving there would shrink the largest packet InputPackets accepts.
func TestMaxContentPaddingWithoutRandomTrailers(t *testing.T) {
	pair := genTestPair(t, true)
	dev := pair[0].dev
	peer := onlyPeer(t, dev)

	peer.udpWindow.Store(1420)

	if got := dev.maxContentPadding(peer); got != PaddingMultiple {
		t.Fatalf("maxContentPadding = %d, want %d", got, PaddingMultiple)
	}
}

// TestMaxContentPaddingPrefersContentPaddingAddition keeps the explicit
// ContentPaddingAddition range winning over the trailer bound: RoutineEncryption
// checks it first, so reserving the (larger) window would be dead headroom.
func TestMaxContentPaddingPrefersContentPaddingAddition(t *testing.T) {
	pair := genTestPair(t, true, "random_trailers", "true", "content_padding_addition", "40-40")
	dev := pair[0].dev
	peer := onlyPeer(t, dev)

	peer.udpWindow.Store(1420)

	if got := dev.maxContentPadding(peer); got != 40 {
		t.Fatalf("maxContentPadding = %d, want 40", got)
	}
}
