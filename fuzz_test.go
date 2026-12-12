package zeroconf

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/evcc-io/zeroconf/v3/mocks"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/mock"
)

// fuzzSources are the senders FuzzServerParsePacket picks from: on-link and
// off-link, on the mDNS port and from a legacy resolver port.
var fuzzSources = []struct {
	addr   *net.UDPAddr
	onLink bool
}{
	{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}, true},
	{&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353}, false},
	{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}, true},
	{&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 54321}, false},
	{&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 5353}, true},
	{&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 54321}, false},
}

func fuzzPack(f *testing.F, m *dns.Msg) []byte {
	f.Helper()
	b, err := m.Pack()
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// fuzzSeeds returns realistic mDNS packets for the service myservice._http._tcp.local.
func fuzzSeeds(f *testing.F) [][]byte {
	const (
		service  = "_http._tcp.local."
		instance = "myservice._http._tcp.local."
		host     = "myhost.local."
	)
	hdr := func(name string, rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 120}
	}
	srv := &dns.SRV{Hdr: hdr(instance, dns.TypeSRV), Port: 9090, Target: host}
	txt := &dns.TXT{Hdr: hdr(instance, dns.TypeTXT), Txt: []string{"path=/"}}

	ptrQuery := new(dns.Msg)
	ptrQuery.SetQuestion(service, dns.TypePTR)

	enumQuery := new(dns.Msg)
	enumQuery.SetQuestion("_services._dns-sd._udp.local.", dns.TypePTR)

	probe := new(dns.Msg)
	probe.SetQuestion(instance, dns.TypeANY)
	probe.Ns = []dns.RR{srv, txt}

	// QU question for SRV and TXT, answered by unicast, or as legacy unicast from a port other than 5353
	unicastQuery := new(dns.Msg)
	unicastQuery.Question = []dns.Question{
		{Name: instance, Qtype: dns.TypeSRV, Qclass: dns.ClassINET | qClassCacheFlush},
		{Name: instance, Qtype: dns.TypeTXT, Qclass: dns.ClassINET},
		{Name: host, Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}

	response := new(dns.Msg)
	response.Response = true
	response.Answer = []dns.RR{&dns.PTR{Hdr: hdr(service, dns.TypePTR), Ptr: instance}, srv, txt}
	response.Extra = []dns.RR{
		&dns.A{Hdr: hdr(host, dns.TypeA), A: net.ParseIP("192.168.1.50").To4()},
		&dns.AAAA{Hdr: hdr(host, dns.TypeAAAA), AAAA: net.ParseIP("fe80::50")},
	}

	resp := fuzzPack(f, response)
	return [][]byte{
		fuzzPack(f, ptrQuery),
		fuzzPack(f, enumQuery),
		fuzzPack(f, probe),
		fuzzPack(f, unicastQuery),
		resp,
		resp[:len(resp)/2], // truncated
	}
}

// FuzzServerParsePacket checks that a server never unicasts to an off-link
// sender and never answers responses or while probing.
func FuzzServerParsePacket(f *testing.F) {
	for _, seed := range fuzzSeeds(f) {
		for src := range fuzzSources {
			f.Add(seed, uint8(src), false)
		}
		f.Add(seed, uint8(0), true)
	}

	f.Fuzz(func(t *testing.T, packet []byte, src uint8, probing bool) {
		lo := loopbackInterface(t)
		from := fuzzSources[int(src)%len(fuzzSources)]

		var mu sync.Mutex
		var dsts []net.Addr
		conn := mocks.NewMockPacketConn(t)
		conn.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
			func(b []byte, ifIndex int, dst net.Addr) (int, error) {
				mu.Lock()
				dsts = append(dsts, dst)
				mu.Unlock()
				return len(b), nil
			}).Maybe()

		s := testServer(conn, conn, []net.Interface{lo})
		s.probeConflict = make(chan struct{}, 1)
		s.probeDefer = make(chan struct{}, 1)
		s.service = newServiceEntry("myservice", "_http._tcp", "local")
		s.service.Port = 8080
		s.service.HostName = "myhost.local."
		s.service.Text = []string{"path=/"}
		s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}
		s.service.AddrIPv6 = []net.IP{net.ParseIP("fe80::100")}
		if probing {
			s.setProbeName()
		}

		err := s.parsePacket(packet, lo.Index, from.addr)

		// release delayed shared answers instead of waiting 20-120 ms for them
		close(s.shouldShutdown)
		done := make(chan struct{})
		go func() {
			s.refCount.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("delayed response goroutine did not exit")
		}

		if err != nil {
			return
		}
		var msg dns.Msg
		_ = msg.Unpack(packet)
		for _, dst := range dsts {
			switch {
			case probing:
				t.Errorf("answered while probing: write to %v", dst)
			case msg.Response:
				t.Errorf("answered a response: write to %v", dst)
			case !from.onLink && dst != ipv4Addr && dst != ipv6Addr:
				t.Errorf("unicast to off-link sender %v", dst)
			}
		}
	})
}

// FuzzClientParseEntries feeds arbitrary packets to the client's record parsing
// for both browsing and instance lookup.
func FuzzClientParseEntries(f *testing.F) {
	for _, seed := range fuzzSeeds(f) {
		f.Add(seed, false)
		f.Add(seed, true)
	}

	f.Fuzz(func(t *testing.T, packet []byte, lookup bool) {
		var msg dns.Msg
		if err := msg.Unpack(packet); err != nil {
			return
		}
		instance := ""
		if lookup {
			instance = "myservice"
		}
		params := newLookupParams(instance, "_http._tcp", "local", !lookup, nil, nil)
		now := time.Now()
		for k, e := range parseEntries(&msg, params, now) {
			if e == nil {
				t.Errorf("nil entry for %q", k)
			}
		}
	})
}
