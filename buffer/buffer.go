/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

// Package buffer implements a reusable buffer abstraction.
//
// Wireguard-go's data processing is constrained by both the hosts API,
// and the transformations performed during encapsulation:
//
//  1. Encryption requires tail- and headroom for extra headers and padding.
//     Available via winrio, and pread(2).
//  2. Systems are moving towards coalesced reads for both TCP and UDP.
//     The read data has no gaps for individual slices.
//  3. crypto.AEAD interface requires a contiguous dst []byte for Sealing.
//     So we can't use scatter-gather to inject the gaps.
//
// Until one of these three conditions is changed, the encryption strategy
// is to copy on read into buffers with the required gaps.
// The buffers are right-sized for the packet to avoid memory inflation.
// To recycle said allocations, each buffer carries a recycle function
// that routes it back to its originating pool.
//
// Decryption shrinks each fragment instead of growing, so buffers can pass
// through the pipeline without copying till the egress coalescion.
// Depending on the chosen head of the coalescion, there may or may be no room
// and reallocation is a necessary fallback until we start passing
// buffers in batches.

package buffer

const (
	MaxMessageSize = (1 << 16) - 1 // largest possible UDP datagram
)

// Source produces new Buffers.
type Source interface {

	// Get returns a Buffer of at least the requested size.
	// Implementations may chose to return error if the request can not be fulfilled.
	Get(size int) (*Buffer, error)
}

// Recycler holds state necessary for a correct Buffer return to its originating Source
type Recycler interface {
	Recycle(*Buffer)
}

// Buffer is a reusable slice of bytes of fixed length.
// The returned Data slice must not be retained past Release.
type Buffer struct {
	data     []byte
	recycler Recycler

	// Size is the length of the valid data within the buffer. It does not account for any head- or tailroom.
	// Typically implementations set it to the number of bytes read into the buffer.
	Size int
}

// New creates a standalone Buffer.
func New(b []byte, recycler Recycler) *Buffer {
	return &Buffer{data: b, recycler: recycler}
}

// Make creates a standalone Buffer with a new byte slice of the requested size.
func Make(size int) *Buffer {
	return &Buffer{data: make([]byte, size), recycler: nil}
}

// Data returns the full underlying byte slice of the Buffer.
func (b *Buffer) Data() []byte {
	return b.data
}

// Packet returns a slice starting at the given offset and ending at the end of the valid data in the buffer.
func (b *Buffer) Packet(offset int) []byte {
	return b.data[offset : offset+b.Size]
}

// Release returns the Buffer to its originating Source for reuse.
// The Buffer must not be used after calling Release.
func (b *Buffer) Release() {
	if b.recycler != nil {
		clear(b.data)
		b.recycler.Recycle(b)
	}
}

// ReleaseAll calls Release on each non-nil Buffer in the slice, and sets the slice elements to nil.
func ReleaseAll(bs []*Buffer) {
	for i := range bs {
		if bs[i] != nil {
			bs[i].Release()
			bs[i] = nil
		}
	}
}

// Arena is a Buffer with an internal watermark for sequential allocations.
// FIXME Arena needs a graceful fallback on overflow.
type Arena struct {
	*Buffer
	watermark int
}

// Get returns a slice of the Arena's Buffer of the requested size, and advances the watermark.
func (a *Arena) Get(size int) []byte {
	if a.watermark+size > len(a.Buffer.Data()) {
		panic("arena overflow") // or return a heap-allocated fallback
	}
	b := a.Buffer.Data()[a.watermark : a.watermark+size]
	a.watermark += size
	return b
}

// Flush resets the Arena's watermark to zero, and clears the valid data in the Buffer.
func (a *Arena) Flush() {
	clear(a.Buffer.Data()[:a.watermark])
	a.watermark = 0
}
