/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"testing"
	"time"
)

// TestMaxContentPadding checks that maxContentPadding is a true upper bound on
// the trailing content padding RoutineEncryption can append under the AWG3
// content-padding-ADDITION semantics: a fixed addition picked from [lo, hi]
// (hi bounds it), or the PaddingMultiple round-up fallback when unset.
func TestMaxContentPadding(t *testing.T) {
	cases := []struct {
		name string
		set  string // "" means leave unset (IsZero)
		want int
	}{
		{"unset", "", PaddingMultiple},        // fallback rounds up to PaddingMultiple
		{"zero-zero", "0-0", PaddingMultiple}, // IsZero -> fallback
		{"zero-eight", "0-8", 8},              // addition in [0,8], hi bounds it
		{"fifty-twohundred", "50-200", 200},
		{"zero-twohundred", "0-200", 200},
		{"single", "128", 128}, // single-value range now supported
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &Device{}
			if c.set != "" {
				var r UintRange
				if err := r.FromString(c.set); err != nil {
					t.Fatalf("FromString(%q): %v", c.set, err)
				}
				d.contentPaddingAddition.Store(r)
			}
			// randomTrailers is off on a bare Device, so the peer's udp
			// window is never read and an empty peer is enough here.
			if got := d.maxContentPadding(&Peer{}); got != c.want {
				t.Fatalf("maxContentPadding() = %d, want %d", got, c.want)
			}
		})
	}

	// Sample the real addition path: max added must never exceed the bound.
	d := &Device{}
	var r UintRange
	if err := r.FromString("0-8"); err != nil {
		t.Fatalf("FromString(%q): %v", "0-8", err)
	}
	d.contentPaddingAddition.Store(r)
	p := &Peer{device: d}
	p.udpWindow.Store(DefaultUdpWindow)
	maxAdded := 0
	for i := 0; i < 256; i++ {
		if add := p.randomPaddingAddition(64); add > maxAdded {
			maxAdded = add
		}
	}
	if bound := d.maxContentPadding(p); bound < maxAdded {
		t.Fatalf("maxContentPadding()=%d < real max added %d", bound, maxAdded)
	}
}

// newTestPoolDevice builds a Device with just enough pools/logger wired for the
// keepalive-staging path, without a real bind/tun (so BatchSize is avoided).
func newTestPoolDevice() *Device {
	d := &Device{}
	d.log = NewLogger(LogLevelSilent, "")
	d.pool.messageBuffers = NewWaitPool(0, func() any { return new([MaxMessageSize]byte) })
	d.pool.outboundElements = NewWaitPool(0, func() any { return new(QueueOutboundElement) })
	d.pool.outboundElementsContainer = NewWaitPool(0, func() any {
		return &QueueOutboundElementsContainer{elems: make([]*QueueOutboundElement, 0, 128)}
	})
	return d
}

// TestSendKeepaliveCounterBalance verifies that SendKeepalive stages a container
// while incrementing stagedPackets, so the later decrement on consume nets to
// zero and the counter never goes negative (which would disable the
// staged-queue cap of InputPackets and Peer.WritePackets).
func TestSendKeepaliveCounterBalance(t *testing.T) {
	d := newTestPoolDevice()
	peer := &Peer{device: d}
	peer.queue.staged = make(chan *QueueOutboundElementsContainer, QueueStagedSize)
	peer.isRunning.Store(true)

	// Device is left down (deviceStateDown), so SendStagedPackets returns early
	// and the staged keepalive container is left in the queue for us to drain.
	for i := 0; i < 50; i++ {
		peer.SendKeepalive()
		if got := peer.stagedPackets.Load(); got < 0 {
			t.Fatalf("counter went negative after SendKeepalive: %d", got)
		}
		// Exactly one keepalive container is staged (guard skips if staged != 0).
		if got := peer.stagedPackets.Load(); got != 1 {
			t.Fatalf("staged backlog = %d, want 1", got)
		}
		// Drain it the way the consume paths do (decrement by len(elems)).
		peer.FlushStagedPackets()
		if got := peer.stagedPackets.Load(); got != 0 {
			t.Fatalf("counter after flush = %d, want 0", got)
		}
	}

	if got := peer.stagedPackets.Load(); got != 0 {
		t.Fatalf("final counter = %d, want 0", got)
	}
}

// TestWritePacketsWaitsForOutboundSpace pins the backpressure contract of
// Peer.WritePackets: with the outbound pipeline full it blocks instead of
// dropping, and resumes once the pipeline drains below the cap.
func TestWritePacketsWaitsForOutboundSpace(t *testing.T) {
	d := newTestPoolDevice()
	peer := &Peer{device: d}
	peer.queue.staged = make(chan *QueueOutboundElementsContainer, QueueStagedSize)
	peer.isRunning.Store(true)
	peer.queuedOutboundPackets.Store(maxQueuedOutboundPackets)

	done := make(chan struct{})
	go func() {
		peer.WritePackets([][]byte{make([]byte, 64)})
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("WritePackets returned while the outbound pipeline was full")
	case <-time.After(50 * time.Millisecond):
	}

	peer.releaseOutboundPackets(1)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WritePackets did not resume after outbound space was released")
	}
	// Device is down, so the packet stays staged for us to see.
	if got := peer.stagedPackets.Load(); got != 1 {
		t.Fatalf("staged packets = %d, want 1", got)
	}
	peer.FlushStagedPackets()
}

// TestWritePacketsReturnsOnStop: a writer blocked on a full pipeline must not
// outlive the peer.
func TestWritePacketsReturnsOnStop(t *testing.T) {
	d := newTestPoolDevice()
	peer := &Peer{device: d}
	peer.queue.staged = make(chan *QueueOutboundElementsContainer, QueueStagedSize)
	peer.isRunning.Store(true)
	peer.queuedOutboundPackets.Store(maxQueuedOutboundPackets)

	done := make(chan struct{})
	go func() {
		peer.WritePackets([][]byte{make([]byte, 64)})
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	peer.isRunning.Store(false)
	peer.wakeOutboundWaiters()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WritePackets stayed blocked after the peer stopped")
	}
	if got := peer.stagedPackets.Load(); got != 0 {
		t.Fatalf("staged packets = %d, want 0", got)
	}
}
