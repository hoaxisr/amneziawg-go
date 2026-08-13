/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// cookieReplyElem builds the handshake element a responder would have queued
// after receiving an initiation from the other end of the pair, which is what
// SendHandshakeCookie answers.
func cookieReplyElem(t *testing.T, pair testPair) *QueueHandshakeElement {
	t.Helper()

	initiatingPeer := onlyPeer(t, pair[0].dev)
	msg, err := pair[0].dev.CreateMessageInitiation(initiatingPeer)
	if err != nil {
		t.Fatalf("CreateMessageInitiation: %v", err)
	}

	buffer := new([MaxMessageSize]byte)
	writer := bytes.NewBuffer(buffer[:0])
	if err := binary.Write(writer, binary.LittleEndian, msg); err != nil {
		t.Fatalf("serialize initiation: %v", err)
	}
	packet := writer.Bytes()
	initiatingPeer.cookieGenerator.AddMacs(packet)

	respondingPeer := onlyPeer(t, pair[1].dev)
	respondingPeer.endpoint.Lock()
	endpoint := respondingPeer.endpoint.val
	respondingPeer.endpoint.Unlock()
	if endpoint == nil {
		t.Fatal("responder peer has no endpoint configured")
	}

	return &QueueHandshakeElement{
		msgType:  MessageInitiationType,
		packet:   packet,
		endpoint: endpoint,
		buffer:   buffer,
	}
}

// TestSendHandshakeCookieWithoutTrailers pins the buffer arithmetic of the
// cookie reply. The reply buffer is sized len+trailer, and the trailer is zero
// whenever random trailers are off — writing that zero into make's cap argument
// panics on every cookie reply, and a cookie reply is reachable by anyone
// holding a client config: MAC1 checks out from the device public key, and a
// burst of initiations puts the device under load.
func TestSendHandshakeCookieWithoutTrailers(t *testing.T) {
	pair := genTestPair(t, true)
	elem := cookieReplyElem(t, pair)

	if err := pair[1].dev.SendHandshakeCookie(elem); err != nil {
		t.Fatalf("SendHandshakeCookie: %v", err)
	}
}

// TestSendHandshakeCookieWithTrailers is the same path with random trailers on,
// where the trailer is non-zero but still smaller than the reply itself.
func TestSendHandshakeCookieWithTrailers(t *testing.T) {
	pair := genTestPair(t, true, "random_trailers", "true")
	elem := cookieReplyElem(t, pair)

	if err := pair[1].dev.SendHandshakeCookie(elem); err != nil {
		t.Fatalf("SendHandshakeCookie: %v", err)
	}
}
