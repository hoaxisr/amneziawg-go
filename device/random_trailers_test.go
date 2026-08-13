/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import "testing"

// TestTwoDevicePingRandomTrailers is the plain two-device ping with random
// trailers on both ends: handshakes carry a random tail outside the encryption
// and data packets carry it inside, so the receiver's length checks have to
// accept both. Trailers are not negotiated on the wire, so this only proves
// 3.1-to-3.1; a 3.0 peer drops the padded handshakes silently.
func TestTwoDevicePingRandomTrailers(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true, "random_trailers", "true")
	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
	t.Run("ping 1.0.0.2", func(t *testing.T) {
		pair.Send(t, Pong, nil)
	})
}

// TestTwoDevicePingDisableCookies pins that suppressing cookie replies does not
// break an ordinary handshake: cookies only enter the picture under load.
func TestTwoDevicePingDisableCookies(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true, "disable_cookies", "true")
	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
}

// TestTwoDevicePingRandomTrailersWithJunk combines trailers with junk packets:
// the junk precedes the handshake in the same batch while the trailer extends
// the handshake itself, so the two have to compose.
//
// Sx padding is deliberately left out. Any config that sets s1-s4 loses the
// first data packet a fifth to a half of the time, on 3.1 and on the pre-3.1
// base alike: QueueOutboundElement.padding is captured from the device when the
// element is created and never refreshed, so a packet staged around a padding
// change goes out with the old Sx while the peer decodes with the new one and
// silently fails to classify it. That is an upstream defect, unrelated to
// trailers — pinning it here would only make our suite flaky.
func TestTwoDevicePingRandomTrailersWithJunk(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true,
		"random_trailers", "true",
		"jc", "3",
		"jmin", "50",
		"jmax", "100",
	)
	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
}
