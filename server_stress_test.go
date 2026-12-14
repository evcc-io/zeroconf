package zeroconf

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evcc-io/zeroconf/v3/mocks"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/mock"
)

// TestServer_Stress must pass under -race: queries, text updates and name conflicts
// run against a probing server, which is then shut down while they continue.
func TestServer_Stress(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var sent atomic.Int32
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			sent.Add(1)
			return len(b), nil
		}).Maybe()
	mockIPv4.EXPECT().Close().Return(nil).Once()

	lo := loopbackInterface(t)
	s := testServer(mockIPv4, nil, []net.Interface{lo})
	s.probeConflict = make(chan struct{}, 1)
	s.probeDefer = make(chan struct{}, 1)
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}

	// the questions name the first instance: after a rename they go unanswered, which is load as well
	questions := []dns.Question{
		{Name: "_http._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET},
		{Name: "myservice._http._tcp.local.", Qtype: dns.TypeANY, Qclass: dns.ClassINET},
		{Name: "myservice._http._tcp.local.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET},
		{Name: "myhost.local.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	legacy := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}

	s.setProbeName()
	s.refCount.Add(1)
	go s.probe()

	loop := func(fn func(i int)) {
		for i := 0; ; i++ {
			select {
			case <-s.shouldShutdown:
				return
			default:
				fn(i)
				time.Sleep(time.Millisecond)
			}
		}
	}
	// like recvLoop, the query routines are counted by the server and end on shutdown
	for _, from := range []net.Addr{peer, peer, legacy} {
		s.refCount.Add(1)
		go func() {
			defer s.refCount.Done()
			loop(func(i int) {
				query := new(dns.Msg)
				query.Question = []dns.Question{questions[i%len(questions)]}
				_ = s.handleQuery(query, lo.Index, from)
			})
		}()
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		loop(func(i int) {
			s.SetText([]string{"round=" + string(rune('a'+i%26))})
		})
	})

	conflict := func() {
		s.nameMu.RLock()
		name := s.service.ServiceInstanceName()
		s.nameMu.RUnlock()

		resp := new(dns.Msg)
		resp.Response = true
		resp.Answer = []dns.RR{&dns.SRV{
			Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120},
			Port:   80,
			Target: "other.local.",
		}}
		_ = s.handleQuery(resp, lo.Index, peer)
	}

	// conflicts while probing, then time to claim the name and answer, then a conflict after the claim
	for range 3 {
		time.Sleep(200 * time.Millisecond)
		conflict()
	}
	time.Sleep(1500 * time.Millisecond)
	conflict()
	time.Sleep(300 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		s.Shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return under load")
	}

	wg.Wait()

	if sent.Load() == 0 {
		t.Error("server sent nothing")
	}
	if s.service.Instance == "myservice" {
		t.Error("expected the instance to be renamed after the conflicts")
	}
}
