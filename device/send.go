/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

/* Outbound flow
 *
 * 1. TUN queue
 * 2. Routing (sequential)
 * 3. Nonce assignment (sequential)
 * 4. Encryption (parallel)
 * 5. Transmission (sequential)
 *
 * The functions in this file occur (roughly) in the order in
 * which the packets are processed.
 *
 * Locking, Producers and Consumers
 *
 * The order of packets (per peer) must be maintained,
 * but encryption of packets happen out-of-order:
 *
 * The sequential consumers will attempt to take the lock,
 * workers release lock when they have completed work (encryption) on the packet.
 *
 * If the element is inserted into the "encryption queue",
 * the content is preceded by enough "junk" to contain the transport header
 * (to allow the construction of transport messages in-place)
 */

type QueueOutboundElement struct {
	buffer      *[MaxMessageSize]byte // slice holding the packet data
	packet      []byte                // slice of "buffer" (always!)
	nonce       uint64                // nonce for encryption
	keypair     *Keypair              // keypair for encryption
	peer        *Peer                 // related peer
	padding     uint32
	isKeepalive bool
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}

func (device *Device) NewOutboundElement() *QueueOutboundElement {
	elem := device.GetOutboundElement()
	elem.buffer = device.GetMessageBuffer()
	elem.nonce = 0
	elem.padding = device.paddings.transport.Load()
	elem.isKeepalive = false
	// keypair and peer were cleared (if necessary) by clearPointers.
	return elem
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueOutboundElement) clearPointers() {
	elem.buffer = nil
	elem.packet = nil
	elem.keypair = nil
	elem.peer = nil
}

/* Queues a keepalive if no packets are queued for peer
 */
func (peer *Peer) SendKeepalive() {
	if len(peer.queue.staged) == 0 && peer.isRunning.Load() {
		elem := peer.device.NewOutboundElement()
		elem.isKeepalive = true
		elemsContainer := peer.device.GetOutboundElementsContainer()
		elemsContainer.elems = append(elemsContainer.elems, elem)
		select {
		case peer.queue.staged <- elemsContainer:
			peer.stagedPackets.Add(1)
			peer.device.log.Verbosef("%v - Sending keepalive packet", peer)
		default:
			peer.device.PutMessageBuffer(elem.buffer)
			peer.device.PutOutboundElement(elem)
			peer.device.PutOutboundElementsContainer(elemsContainer)
		}
	}
	peer.SendStagedPackets()
}

func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {
	if !isRetry {
		peer.timers.handshakeAttempts.Store(0)
		peer.timers.maxHandshakeAttempts.Store(peer.device.maxHandshakeAttemps())
	}

	timeout := peer.device.rekeyMinTimeout()

	peer.handshake.mutex.RLock()
	if time.Since(peer.handshake.lastSentHandshake) < timeout {
		peer.handshake.mutex.RUnlock()
		return nil
	}
	peer.handshake.mutex.RUnlock()

	peer.handshake.mutex.Lock()
	if time.Since(peer.handshake.lastSentHandshake) < timeout {
		peer.handshake.mutex.Unlock()
		return nil
	}
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake initiation", peer)

	candidates := peer.resolveEndpoints()

	msg, err := peer.device.CreateMessageInitiation(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create initiation message: %v", peer, err)
		return err
	}

	var sendBuffer [][]byte

	for _, ipacket := range peer.device.ipackets {
		if ipacket != nil {
			buf := make([]byte, ipacket.ObfuscatedLen(0))
			ipacket.Obfuscate(buf, nil)
			sendBuffer = append(sendBuffer, buf)
		}
	}

	sendBuffer = append(sendBuffer, peer.device.JunkPackets()...)

	padding := int(peer.device.paddings.init.Load())
	trailerLen := max(peer.randomTrailer(padding+MessageInitiationSize), 0)

	buf := make([]byte, padding+MessageInitiationSize+trailerLen)

	crypt := buf[:padding]
	rand.Read(crypt)

	writer := bytes.NewBuffer(buf[padding:padding])
	binary.Write(writer, binary.LittleEndian, msg)
	packet := writer.Bytes()
	peer.cookieGenerator.AddMacs(packet)

	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()

	cip, err := peer.device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
	if err != nil {
		return err
	}
	if cip != nil {
		cip.XORKeyStream(packet, packet)
	}

	trailer := buf[padding+MessageInitiationSize:]
	rand.Read(trailer)

	sendBuffer = append(sendBuffer, buf)
	if len(candidates) > 0 {
		// Junk packets stay in the same batch: they must precede the
		// initiation on every endpoint they are sent to.
		err = peer.sendHandshakeBuffers(sendBuffer, candidates)
	} else {
		err = peer.SendBuffers(sendBuffer)
	}
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake initiation: %v", peer, err)
	}
	peer.timersHandshakeInitiated()

	return err
}

func (peer *Peer) SendHandshakeResponse() error {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake response", peer)

	response, err := peer.device.CreateMessageResponse(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create response message: %v", peer, err)
		return err
	}

	padding := int(peer.device.paddings.response.Load())
	trailerLen := max(peer.randomTrailer(padding+MessageResponseSize), 0)

	buf := make([]byte, padding+MessageResponseSize+trailerLen)

	crypt := buf[:padding]
	rand.Read(crypt)

	writer := bytes.NewBuffer(buf[padding:padding])
	binary.Write(writer, binary.LittleEndian, response)
	packet := writer.Bytes()
	peer.cookieGenerator.AddMacs(packet)

	err = peer.BeginSymmetricSession()
	if err != nil {
		peer.device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
		return err
	}

	peer.timersSessionDerived()
	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()

	cip, err := peer.device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
	if err != nil {
		return err
	}
	if cip != nil {
		cip.XORKeyStream(packet, packet)
	}

	trailer := buf[padding+MessageResponseSize:]
	rand.Read(trailer)

	// TODO: allocation could be avoided
	err = peer.SendBuffers([][]byte{buf})
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake response: %v", peer, err)
	}
	return err
}

func (device *Device) SendHandshakeCookie(initiatingElem *QueueHandshakeElement) error {
	device.log.Verbosef("Sending cookie response for denied handshake message for %v", initiatingElem.endpoint.DstToString())

	sender := binary.LittleEndian.Uint32(initiatingElem.packet[4:8])
	msgType := device.headers.cookie.Load().PickOne()

	reply, err := device.cookieChecker.CreateReply(
		initiatingElem.packet,
		sender,
		initiatingElem.endpoint.DstToBytes(),
		msgType,
	)
	if err != nil {
		device.log.Errorf("Failed to create cookie reply: %v", err)
		return err
	}

	padding := int(device.paddings.cookie.Load())
	trailerLen := max(device.randomTrailer(padding+MessageCookieReplySize), 0)

	buf := make([]byte, padding+MessageCookieReplySize+trailerLen)

	crypt := buf[:padding]
	rand.Read(crypt)

	writer := bytes.NewBuffer(buf[padding:padding])
	binary.Write(writer, binary.LittleEndian, reply)
	packet := writer.Bytes()

	cip, err := device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
	if err != nil {
		return err
	}
	if cip != nil {
		cip.XORKeyStream(packet, packet)
	}

	trailer := buf[padding+MessageCookieReplySize:]
	rand.Read(trailer)

	// TODO: allocation could be avoided
	device.net.bind.Send([][]byte{buf}, initiatingElem.endpoint)
	return nil
}

func (peer *Peer) keepKeyFreshSending() {
	keypair := peer.keypairs.Current()
	if keypair == nil {
		return
	}
	nonce := keypair.sendNonce.Load()
	if nonce > RekeyAfterMessages || (keypair.isInitiator && time.Since(keypair.created) > peer.device.keyRefreshTimeoutSending()) {
		peer.SendHandshakeInitiation(false)
	}
}

func (device *Device) RoutineReadFromTUN() {
	defer func() {
		device.log.Verbosef("Routine: TUN reader - stopped")
		device.state.stopping.Done()
		device.queue.encryption.wg.Done()
	}()

	device.log.Verbosef("Routine: TUN reader - started")

	var (
		batchSize   = device.BatchSize()
		readErr     error
		elems       = make([]*QueueOutboundElement, batchSize)
		bufs        = make([][]byte, batchSize)
		elemsByPeer = make(map[*Peer]*QueueOutboundElementsContainer, batchSize)
		count       = 0
		sizes       = make([]int, batchSize)
	)

	for i := range elems {
		elems[i] = device.NewOutboundElement()
		bufs[i] = elems[i].buffer[:]
	}

	defer func() {
		for _, elem := range elems {
			if elem != nil {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
		}
	}()

	for {
		padding := device.paddings.transport.Load()
		offset := MessageTransportHeaderSize + int(padding)

		// read packets
		count, readErr = device.tun.device.Read(bufs, sizes, offset)
		for i := 0; i < count; i++ {
			if sizes[i] < 1 {
				continue
			}

			elem := elems[i]
			elem.packet = bufs[i][offset : offset+sizes[i]]
			elem.padding = padding

			// lookup peer
			var peer *Peer
			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				dst := elem.packet[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
				peer = device.allowedips.Lookup(dst)

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				dst := elem.packet[IPv6offsetDst : IPv6offsetDst+net.IPv6len]
				peer = device.allowedips.Lookup(dst)

			default:
				device.log.Verbosef("Received packet with unknown IP version")
			}

			if peer == nil {
				continue
			}
			elemsForPeer, ok := elemsByPeer[peer]
			if !ok {
				elemsForPeer = device.GetOutboundElementsContainer()
				elemsByPeer[peer] = elemsForPeer
			}
			elemsForPeer.elems = append(elemsForPeer.elems, elem)
			elems[i] = device.NewOutboundElement()
			bufs[i] = elems[i].buffer[:]
		}

		for peer, elemsForPeer := range elemsByPeer {
			if peer.isRunning.Load() {
				peer.StagePackets(elemsForPeer)
				peer.SendStagedPackets()
			} else {
				for _, elem := range elemsForPeer.elems {
					device.PutMessageBuffer(elem.buffer)
					device.PutOutboundElement(elem)
				}
				device.PutOutboundElementsContainer(elemsForPeer)
			}
			delete(elemsByPeer, peer)
		}

		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) {
				// TODO: record stat for this
				// This will happen if MSS is surprisingly small (< 576)
				// coincident with reasonably high throughput.
				device.log.Verbosef("Dropped some packets from multi-segment read: %v", readErr)
				continue
			}
			if !device.isClosed() {
				if !errors.Is(readErr, os.ErrClosed) {
					device.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				}
				go device.Close()
			}
			return
		}
	}
}

const (
	maxStagedPackets         = 128
	maxQueuedOutboundPackets = 1024
)

// InputPacketRef references one IP packet destined for a peer, together with
// the peer selector (its destination IP). PacketSlices may be a single slice or
// a scattered packet; they are concatenated into one pooled buffer.
type InputPacketRef struct {
	Destination  []byte
	PacketSlices [][]byte
}

// newInputElement copies an injected packet into a pooled message buffer at
// the RoutineReadFromTUN content offset. amneziawg keeps a fixed
// *[MaxMessageSize]byte buffer laid out as [Sx front padding | transport
// header | content]; RoutineEncryption then appends trailing content padding
// (up to the configured content-padding multiple) and the AEAD tag in place.
// Room for all of it is reserved so nothing runs past the buffer.
func (device *Device) newInputElement(peer *Peer, packetSlices ...[]byte) *QueueOutboundElement {
	var totalLength int
	for _, packetSlice := range packetSlices {
		totalLength += len(packetSlice)
	}
	padding := int(device.paddings.transport.Load())
	requiredLength := padding + MessageTransportHeaderSize + totalLength + device.maxContentPadding(peer) + chacha20poly1305.Overhead
	if requiredLength > MaxMessageSize {
		return nil
	}
	elem := device.NewOutboundElement()
	elem.padding = uint32(padding)
	packet := elem.buffer[MessageTransportHeaderSize+padding:]
	var n int
	for _, packetSlice := range packetSlices {
		n += copy(packet[n:], packetSlice)
	}
	elem.packet = packet[:n]
	return elem
}

// InputPackets injects whole IP packets without waiting: packets for a peer
// whose pipeline is full are dropped. Packets matching no peer are returned
// (the caller may answer them, e.g. with an ICMP unreachable).
func (device *Device) InputPackets(packets []*InputPacketRef) []*InputPacketRef {
	var unmatched []*InputPacketRef
	elemsByPeer := make(map[*Peer][]*QueueOutboundElementsContainer)
	for _, packetRef := range packets {
		peer := device.allowedips.Lookup(packetRef.Destination)
		if peer == nil {
			unmatched = append(unmatched, packetRef)
			continue
		}
		if peer.stagedPackets.Load() >= maxStagedPackets || peer.queuedOutboundPackets.Load() >= maxQueuedOutboundPackets {
			continue
		}
		elem := device.newInputElement(peer, packetRef.PacketSlices...)
		if elem == nil {
			continue
		}
		containers := elemsByPeer[peer]
		if len(containers) == 0 || len(containers[len(containers)-1].elems) >= conn.IdealBatchSize {
			containers = append(containers, device.GetOutboundElementsContainer())
			elemsByPeer[peer] = containers
		}
		elemsForPeer := containers[len(containers)-1]
		elemsForPeer.elems = append(elemsForPeer.elems, elem)
	}
	for peer, containers := range elemsByPeer {
		for _, elemsForPeer := range containers {
			peer.stageInputPackets(elemsForPeer)
		}
		peer.SendStagedPackets()
	}
	return unmatched
}

// WritePackets injects whole IP packets routed to this peer, waiting while the
// peer's encryption and transmission pipeline is full. Packets are dropped if
// the peer stops or is still waiting for a handshake with a full staged queue.
func (peer *Peer) WritePackets(packets [][]byte) {
	device := peer.device
	for len(packets) > 0 {
		if !peer.waitOutboundSpace() {
			return
		}
		batch := packets[:min(len(packets), conn.IdealBatchSize)]
		packets = packets[len(batch):]
		if peer.stagedPackets.Load() >= maxStagedPackets {
			continue
		}
		elemsForPeer := device.GetOutboundElementsContainer()
		for _, packet := range batch {
			elem := device.newInputElement(peer, packet)
			if elem != nil {
				elemsForPeer.elems = append(elemsForPeer.elems, elem)
			}
		}
		peer.stageInputPackets(elemsForPeer)
		peer.SendStagedPackets()
	}
}

func (peer *Peer) stageInputPackets(elemsForPeer *QueueOutboundElementsContainer) {
	if len(elemsForPeer.elems) > 0 && peer.isRunning.Load() {
		peer.StagePackets(elemsForPeer)
		return
	}
	for _, elem := range elemsForPeer.elems {
		peer.device.PutMessageBuffer(elem.buffer)
		peer.device.PutOutboundElement(elem)
	}
	peer.device.PutOutboundElementsContainer(elemsForPeer)
}

func (peer *Peer) StagePackets(elems *QueueOutboundElementsContainer) {
	peer.stagedPackets.Add(int32(len(elems.elems)))
	for {
		select {
		case peer.queue.staged <- elems:
			return
		default:
			peer.dropOldestStaged()
		}
	}
}

func (peer *Peer) dropOldestStaged() bool {
	select {
	case tooOld := <-peer.queue.staged:
		peer.stagedPackets.Add(-int32(len(tooOld.elems)))
		for _, elem := range tooOld.elems {
			peer.device.PutMessageBuffer(elem.buffer)
			peer.device.PutOutboundElement(elem)
		}
		peer.device.PutOutboundElementsContainer(tooOld)
		return true
	default:
		return false
	}
}

func (peer *Peer) waitOutboundSpace() bool {
	for {
		if !peer.isRunning.Load() {
			return false
		}
		if peer.queuedOutboundPackets.Load() < maxQueuedOutboundPackets {
			return true
		}
		peer.outboundSpace.Lock()
		if peer.outboundSpace.ready == nil {
			peer.outboundSpace.ready = make(chan struct{})
		}
		ready := peer.outboundSpace.ready
		peer.outboundSpace.Unlock()
		if !peer.isRunning.Load() {
			return false
		}
		if peer.queuedOutboundPackets.Load() < maxQueuedOutboundPackets {
			return true
		}
		<-ready
	}
}

func (peer *Peer) releaseOutboundPackets(count int) {
	remaining := peer.queuedOutboundPackets.Add(-int32(count))
	if remaining < maxQueuedOutboundPackets && remaining+int32(count) >= maxQueuedOutboundPackets {
		peer.wakeOutboundWaiters()
	}
}

func (peer *Peer) wakeOutboundWaiters() {
	peer.outboundSpace.Lock()
	if peer.outboundSpace.ready != nil {
		close(peer.outboundSpace.ready)
		peer.outboundSpace.ready = nil
	}
	peer.outboundSpace.Unlock()
}

func (peer *Peer) SendStagedPackets() {
top:
	if len(peer.queue.staged) == 0 || !peer.device.isUp() {
		return
	}

	keypair := peer.keypairs.Current()
	if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages || time.Since(keypair.created) >= peer.device.keychainExpireTime() {
		peer.SendHandshakeInitiation(false)
		return
	}

	for {
		var elemsContainerOOO *QueueOutboundElementsContainer
		select {
		case elemsContainer := <-peer.queue.staged:
			peer.stagedPackets.Add(-int32(len(elemsContainer.elems)))
			i := 0
			for _, elem := range elemsContainer.elems {
				elem.peer = peer
				elem.nonce = keypair.sendNonce.Add(1) - 1
				if elem.nonce >= RejectAfterMessages {
					keypair.sendNonce.Store(RejectAfterMessages)
					if elemsContainerOOO == nil {
						elemsContainerOOO = peer.device.GetOutboundElementsContainer()
					}
					elemsContainerOOO.elems = append(elemsContainerOOO.elems, elem)
					continue
				} else {
					elemsContainer.elems[i] = elem
					i++
				}

				elem.keypair = keypair
			}
			elemsContainer.Lock()
			elemsContainer.elems = elemsContainer.elems[:i]

			if elemsContainerOOO != nil {
				peer.StagePackets(elemsContainerOOO) // XXX: Out of order, but we can't front-load go chans
			}

			if len(elemsContainer.elems) == 0 {
				peer.device.PutOutboundElementsContainer(elemsContainer)
				goto top
			}

			// add to parallel and sequential queue
			if peer.isRunning.Load() {
				peer.queuedOutboundPackets.Add(int32(len(elemsContainer.elems)))
				peer.queue.outbound.c <- elemsContainer
				peer.device.queue.encryption.c <- elemsContainer
			} else {
				for _, elem := range elemsContainer.elems {
					peer.device.PutMessageBuffer(elem.buffer)
					peer.device.PutOutboundElement(elem)
				}
				peer.device.PutOutboundElementsContainer(elemsContainer)
			}

			if elemsContainerOOO != nil {
				goto top
			}
		default:
			return
		}
	}
}

func (peer *Peer) FlushStagedPackets() {
	for peer.dropOldestStaged() {
	}
}

func calculatePaddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	paddedSize := ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1))
	if paddedSize > mtu {
		paddedSize = mtu
	}
	return paddedSize - lastUnit
}

func (peer *Peer) randomPaddingAddition(packetSize int) int {
	addition := peer.device.contentPaddingAddition.Load()

	if addition.IsZero() {
		return -1
	}

	udpWindow := int(peer.udpWindow.Load())
	if udpWindow < packetSize {
		return 0
	}

	add := int(addition.PickOne())
	space := udpWindow - packetSize
	if add > space {
		add = space
	}
	return add
}

func (device *Device) randomTrailer(packetSize int) int {
	if !device.randomTrailers.Load() {
		return -1
	}

	if DefaultUdpWindow < packetSize {
		return 0
	}
	return int(fastrandn(uint32(DefaultUdpWindow - packetSize)))
}

func (peer *Peer) randomTrailer(packetSize int) int {
	if !peer.device.randomTrailers.Load() {
		return -1
	}

	udpWindow := int(peer.udpWindow.Load())
	if udpWindow < packetSize {
		return 0
	}
	return int(fastrandn(uint32(udpWindow - packetSize)))
}

// maxContentPadding returns an upper bound on the trailing content padding that
// RoutineEncryption may append to a packet for this peer, so InputPackets can
// reserve room for it in the fixed message buffer. RoutineEncryption picks its
// source in this order, and the bound follows the same order:
//   - a configured ContentPaddingAddition range: a fixed addition is picked from
//     [lo, hi] (capped to the peer's udp window there), so hi bounds that branch;
//   - random trailers: bounded by the peer's udp window, since the trailer is
//     drawn so the whole datagram stays inside that window;
//   - otherwise the packet is rounded up to PaddingMultiple.
func (device *Device) maxContentPadding(peer *Peer) int {
	addition := device.contentPaddingAddition.Load()
	if !addition.IsZero() {
		return int(addition.Hi())
	}
	if device.randomTrailers.Load() {
		return int(peer.udpWindow.Load())
	}
	return PaddingMultiple
}

/* Encrypts the elements in the queue
 * and marks them for sequential consumption (by releasing the mutex)
 *
 * Obs. One instance per core
 */
func (device *Device) RoutineEncryption(id int) {
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: encryption worker %d - stopped", id)
	device.log.Verbosef("Routine: encryption worker %d - started", id)

	for elemsContainer := range device.queue.encryption.c {
		for _, elem := range elemsContainer.elems {
			udpWindow := elem.padding + MinMessageSize + uint32(len(elem.packet))
			if elem.peer.udpWindow.Load() < udpWindow {
				elem.peer.udpWindow.Store(udpWindow)
			}

			// fill crypto padding
			crypt := elem.buffer[:elem.padding]
			rand.Read(crypt)

			// populate header fields
			header := elem.buffer[elem.padding : elem.padding+MessageTransportHeaderSize]

			fieldType := header[0:4]
			fieldReceiver := header[4:8]
			fieldNonce := header[8:16]

			binary.LittleEndian.PutUint32(fieldType, device.headers.transport.Load().PickOne())
			binary.LittleEndian.PutUint32(fieldReceiver, elem.keypair.remoteIndex)
			binary.LittleEndian.PutUint64(fieldNonce, elem.nonce)

			packetSize := len(elem.packet) + MinMessageSize + int(elem.padding)
			mtu := int(device.tun.mtu.Load())

			paddingSize := elem.peer.randomPaddingAddition(packetSize)
			if paddingSize < 0 {
				paddingSize = elem.peer.randomTrailer(packetSize)
			}
			if paddingSize < 0 {
				// pad content to multiple of 16
				paddingSize = calculatePaddingSize(len(elem.packet), mtu)
			}

			// append trailing zeroes
			oldLen := len(elem.packet)
			elem.packet = slices.Grow(elem.packet, paddingSize)
			elem.packet = elem.packet[:oldLen+paddingSize]
			clear(elem.packet[oldLen:])

			// encrypt content and release to consumer

			binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
			elem.packet = elem.keypair.send.Seal(
				elem.buffer[:elem.padding+MessageTransportHeaderSize],
				nonce[:],
				elem.packet,
				nil,
			)

			cip, err := device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
			if err != nil {
				device.log.Errorf("Routing: header obfuscation failed - packet dropped")
				elem.packet = nil
				continue
			}
			if cip != nil {
				cip.XORKeyStream(header, header)
			}
		}
		elemsContainer.Unlock()
	}
}

func (peer *Peer) RoutineSequentialSender(maxBatchSize int) {
	device := peer.device
	defer func() {
		defer device.log.Verbosef("%v - Routine: sequential sender - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential sender - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.outbound.c {
		bufs = bufs[:0]
		if elemsContainer == nil {
			return
		}
		if !peer.isRunning.Load() {
			// peer has been stopped; return re-usable elems to the shared pool.
			// This is an optimization only. It is possible for the peer to be stopped
			// immediately after this check, in which case, elem will get processed.
			// The timers and SendBuffers code are resilient to a few stragglers.
			// TODO: rework peer shutdown order to ensure
			// that we never accidentally keep timers alive longer than necessary.
			elemsContainer.Lock()
			peer.releaseOutboundPackets(len(elemsContainer.elems))
			for _, elem := range elemsContainer.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		dataSent := false
		elemsContainer.Lock()
		for _, elem := range elemsContainer.elems {
			if !elem.isKeepalive {
				dataSent = true
			}

			bufs = append(bufs, elem.packet)
		}

		peer.timersAnyAuthenticatedPacketTraversal()
		peer.timersAnyAuthenticatedPacketSent()

		err := peer.SendBuffers(bufs)
		if dataSent {
			peer.timersDataSent()
		}
		peer.releaseOutboundPackets(len(elemsContainer.elems))

		for _, elem := range elemsContainer.elems {
			device.PutMessageBuffer(elem.buffer)
			device.PutOutboundElement(elem)
		}
		device.PutOutboundElementsContainer(elemsContainer)
		if err != nil {
			var errGSO conn.ErrUDPGSODisabled
			if errors.As(err, &errGSO) {
				device.log.Verbosef(err.Error())
				err = errGSO.RetryErr
			}
		}
		if err != nil {
			device.log.Errorf("%v - Failed to send data packets: %v", peer, err)
			continue
		}

		peer.keepKeyFreshSending()
	}
}
