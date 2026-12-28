package vmess_test

import (
	"sync"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	. "github.com/xtls/xray-core/proxy/vmess"
	"google.golang.org/protobuf/proto"
)

func toAccount(a *Account) protocol.Account {
	account, err := a.AsAccount()
	common.Must(err)
	return account
}

func BenchmarkUserValidator(b *testing.B) {
	for i := 0; i < b.N; i++ {
		v := NewTimedUserValidator()

		for j := 0; j < 1500; j++ {
			id := uuid.New()
			v.Add(&protocol.MemoryUser{
				Email: "test",
				Account: toAccount(&Account{
					Id: id.String(),
				}),
			})
		}

		common.Close(v)
	}
}

type wrongAccount struct{}

func (wrongAccount) Equals(protocol.Account) bool { return false }
func (wrongAccount) ToProto() proto.Message       { return nil }

func TestTimedUserValidatorInvalidAddDoesNotPolluteOrPanic(t *testing.T) {
	v := NewTimedUserValidator()
	defer common.Close(v)

	if err := v.Add(&protocol.MemoryUser{
		Email:   "bad@example.com",
		Account: wrongAccount{},
	}); err == nil {
		t.Fatal("expected error for wrong account type")
	}
	if got := v.GetCount(); got != 0 {
		t.Fatalf("GetCount() = %d after failed Add, want 0", got)
	}
	if v.Remove("bad@example.com") {
		t.Fatal("Remove should return false for rejected user")
	}
}

func TestTimedUserValidatorGetBehaviorSeedConcurrent(t *testing.T) {
	v := NewTimedUserValidator()
	defer common.Close(v)

	id := uuid.New()
	u := &protocol.MemoryUser{
		Email:   "ok@example.com",
		Account: toAccount(&Account{Id: id.String()}),
	}
	common.Must(v.Add(u))

	var wg sync.WaitGroup
	seedCh := make(chan uint64, 16)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seedCh <- v.GetBehaviorSeed()
		}()
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = v.GetAEAD(make([]byte, 16))
		}()
	}
	wg.Wait()
	close(seedCh)

	var first uint64
	for s := range seedCh {
		if first == 0 {
			first = s
		} else if s != first {
			t.Fatalf("inconsistent behavior seed: %d vs %d", s, first)
		}
	}
}

