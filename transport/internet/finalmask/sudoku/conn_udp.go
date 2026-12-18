package sudoku

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

type udpConn struct {
	conn   net.PacketConn
	tables []*table
	pMin   int
	pMax   int

	readBuf   []byte
	decodeBuf []byte
	hintsBuf  []byte

	writeCodec *codec
	encodeBuf  []byte

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func NewUDPConn(raw net.PacketConn, config *Config) (net.PacketConn, error) {
	tables, err := getTables(config)
	if err != nil {
		return nil, err
	}

	pMin, pMax := normalizedPadding(config)
	return &udpConn{
		conn:       raw,
		tables:     tables,
		pMin:       pMin,
		pMax:       pMax,
		readBuf:    make([]byte, 65535),
		decodeBuf:  make([]byte, 0, 2048),
		hintsBuf:   make([]byte, 0, 4),
		writeCodec: newCodec(tables, pMin, pMax),
		encodeBuf:  make([]byte, 0, 12*1024),
	}, nil
}

func (c *udpConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		n, addr, err = c.conn.ReadFrom(c.readBuf)
		if err != nil {
			return n, addr, err
		}

		tableIndex := 0
		var hints, decoded []byte
		hints, decoded, err = decodeBytes(c.tables, &tableIndex, c.readBuf[:n], c.hintsBuf[:0], c.decodeBuf[:0])
		c.hintsBuf = hints[:0]
		c.decodeBuf = decoded[:0]
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "drop packet from ", addr, " with size ", n)
			continue
		}
		if len(hints) != 0 {
			errors.LogError(context.Background(), "drop packet from ", addr, " with size ", n)
			continue
		}
		if len(p) < len(decoded) {
			errors.LogError(context.Background(), "drop packet from ", addr, " with size ", n)
			continue
		}
		copy(p, decoded)
		return len(decoded), addr, nil
	}
}

func (c *udpConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// UDP decoding restarts at table 0 for every datagram, so encoding must do the same.
	c.writeCodec.tableIndex = 0
	if c.pMin != c.pMax {
		c.writeCodec.paddingChance = pickPaddingChance(c.writeCodec.rng, c.pMin, c.pMax)
	}
	encoded, err := c.writeCodec.encodeInto(p, c.encodeBuf)
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}
	c.encodeBuf = encoded[:0]

	_, err = c.conn.WriteTo(encoded, addr)
	if err != nil {
		return 0, err
	}

	return len(p), nil
}

func (c *udpConn) Close() error {
	return c.conn.Close()
}

func (c *udpConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *udpConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *udpConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *udpConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}
