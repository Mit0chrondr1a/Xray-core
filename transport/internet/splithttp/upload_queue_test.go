package splithttp_test

import (
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/transport/internet/splithttp"
)

func Test_regression_readzero(t *testing.T) {
	q := NewUploadQueue(10)
	q.Push(Packet{
		Payload: []byte("x"),
		Seq:     0,
	})
	buf := make([]byte, 20)
	n, err := q.Read(buf)
	common.Must(err)
	if n != 1 {
		t.Error("n=", n)
	}
}

func TestUploadQueueNoLostWakeupWithMultipleParkedPushers(t *testing.T) {
	t.Run("stale-packet-pop-then-gap", func(t *testing.T) {
		for range 10 {
			q := NewUploadQueue(2)
			if err := q.Push(Packet{Payload: []byte("a"), Seq: 0}); err != nil {
				t.Fatalf("Push(0) failed: %v", err)
			}
			buf := make([]byte, 16)
			if n, err := q.Read(buf); err != nil || string(buf[:n]) != "a" {
				t.Fatalf("Read(0) = (%q, %v), want (\"a\", nil)", string(buf[:n]), err)
			}

			// Fill heap to maxPackets with one stale packet (seq 0 < nextSeq 1) and one gap packet (seq 3).
			if err := q.Push(Packet{Payload: []byte("stale"), Seq: 0}); err != nil {
				t.Fatalf("Push(stale 0) failed: %v", err)
			}
			if err := q.Push(Packet{Payload: []byte("d"), Seq: 3}); err != nil {
				t.Fatalf("Push(3) failed: %v", err)
			}

			var pushWG sync.WaitGroup
			started := make(chan struct{}, 2)
			for range 2 {
				pushWG.Add(1)
				go func() {
					defer pushWG.Done()
					started <- struct{}{}
					_ = q.Push(Packet{Payload: []byte("b"), Seq: 1})
				}()
			}
			<-started
			<-started
			time.Sleep(5 * time.Millisecond)

			if err := q.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatalf("SetReadDeadline failed: %v", err)
			}
			n, err := q.Read(buf)
			_ = q.Close()
			pushWG.Wait()
			if err != nil {
				t.Fatalf("Read(1) stalled or failed: %v", err)
			}
			if string(buf[:n]) != "b" {
				t.Fatalf("Read(1) = %q, want \"b\"", string(buf[:n]))
			}
		}
	})

	t.Run("in-order-pop-then-gap", func(t *testing.T) {
		for range 10 {
			q := NewUploadQueue(2)
			if err := q.Push(Packet{Payload: []byte("a"), Seq: 0}); err != nil {
				t.Fatalf("Push(0) failed: %v", err)
			}
			if err := q.Push(Packet{Payload: []byte("c"), Seq: 2}); err != nil {
				t.Fatalf("Push(2) failed: %v", err)
			}

			var pushWG sync.WaitGroup
			started := make(chan struct{}, 2)
			for range 2 {
				pushWG.Add(1)
				go func() {
					defer pushWG.Done()
					started <- struct{}{}
					_ = q.Push(Packet{Payload: []byte("b"), Seq: 1})
				}()
			}
			<-started
			<-started
			time.Sleep(5 * time.Millisecond)

			if err := q.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatalf("SetReadDeadline failed: %v", err)
			}
			buf := make([]byte, 16)
			if n, err := q.Read(buf); err != nil || string(buf[:n]) != "a" {
				_ = q.Close()
				pushWG.Wait()
				t.Fatalf("Read(0) = (%q, %v), want (\"a\", nil)", string(buf[:n]), err)
			}
			n, err := q.Read(buf)
			_ = q.Close()
			pushWG.Wait()
			if err != nil {
				t.Fatalf("Read(1) stalled or failed: %v", err)
			}
			if string(buf[:n]) != "b" {
				t.Fatalf("Read(1) = %q, want \"b\"", string(buf[:n]))
			}
		}
	})
}
