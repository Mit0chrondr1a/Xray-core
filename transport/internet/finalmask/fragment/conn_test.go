package fragment

import (
	"net"
	"testing"
)

func TestFragmentConnSplice(t *testing.T) {
	newConn := func(from, to int64, server bool) *fragmentConn {
		c1, c2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = c2.Close()
		})
		go func() {
			buf := make([]byte, 256)
			for {
				if _, err := c2.Read(buf); err != nil {
					return
				}
			}
		}()
		return &fragmentConn{
			Conn: c1,
			config: &Config{
				PacketsFrom: from,
				PacketsTo:   to,
				LengthsMin:  []int64{1},
				LengthsMax:  []int64{2},
				DelaysMin:   []int64{0},
				DelaysMax:   []int64{0},
			},
			server: server,
		}
	}

	// Always-fragment (0, 0): never splice.
	always := newConn(0, 0, false)
	if always.Splice() {
		t.Fatal("always-fragment must not allow splice")
	}
	_, _ = always.Write([]byte("abc"))
	if always.Splice() {
		t.Fatal("always-fragment must not allow splice after write")
	}

	// tlshello (0, 1): false before first write, true after.
	hello := newConn(0, 1, false)
	if hello.Splice() {
		t.Fatal("tlshello must not splice before first write")
	}
	_, _ = hello.Write([]byte("abc"))
	if !hello.Splice() {
		t.Fatal("tlshello should allow splice after first write")
	}

	// Packet range (1, 3): false for count 0..2, true after 3rd write.
	ranged := newConn(1, 3, false)
	for i := range 3 {
		if ranged.Splice() {
			t.Fatalf("range (1,3) must not splice before write %d", i+1)
		}
		_, _ = ranged.Write([]byte("abc"))
	}
	if !ranged.Splice() {
		t.Fatal("range (1,3) should allow splice after 3rd write")
	}

	// Server mode: never splice.
	srv := newConn(0, 1, true)
	_, _ = srv.Write([]byte("abc"))
	if srv.Splice() {
		t.Fatal("server mode must never allow splice")
	}
}
