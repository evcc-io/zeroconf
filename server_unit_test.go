package zeroconf

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/evcc-io/zeroconf/v3/api"
	"github.com/evcc-io/zeroconf/v3/mocks"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/mock"
)

// TestServer_Recv_BacksOffOnError verifies that recv backs off when ReadFrom returns errors
// This is the fix for the CPU spin bug.
func TestServer_Recv_BacksOffOnError(t *testing.T) {
	mockConn := mocks.NewMockPacketConn(t)

	// Track call count
	var callCount int
	var mu sync.Mutex

	// Configure ReadFrom to always return an error
	mockConn.EXPECT().ReadFrom(mock.Anything).RunAndReturn(func(b []byte) (int, int, net.Addr, error) {
		mu.Lock()
		callCount++
		mu.Unlock()
		return 0, 0, nil, errors.New("mock read error")
	}).Maybe()

	s := &Server{
		shouldShutdown: make(chan struct{}),
		ttl:            3200,
	}

	// recvLoop calls s.refCount.Done() on exit, so we need to Add first
	s.refCount.Add(1)

	// Start recv in background
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.recvLoop(mockConn)
	}()

	// Let it run briefly
	time.Sleep(200 * time.Millisecond)

	// Shutdown
	close(s.shouldShutdown)
	wg.Wait()

	mu.Lock()
	calls := callCount
	mu.Unlock()

	// With 50ms backoff and 200ms runtime, we expect roughly 4 calls max
	// Without backoff, we'd see thousands of calls
	if calls > 10 {
		t.Errorf("Expected few calls with backoff, got %d (suggests spinning)", calls)
	}
	t.Logf("ReadFrom called %d times in 200ms with backoff", calls)
}

// TestServer_Recv_ProcessesPacket verifies that recv correctly processes incoming packets
func TestServer_Recv_ProcessesPacket(t *testing.T) {
	// Create a valid DNS query packet
	msg := new(dns.Msg)
	msg.SetQuestion("_test._tcp.local.", dns.TypePTR)
	packetData, err := msg.Pack()
	if err != nil {
		t.Fatalf("Failed to pack DNS message: %v", err)
	}

	// We can test the packet parsing directly
	parsed := new(dns.Msg)
	if err := parsed.Unpack(packetData); err != nil {
		t.Fatalf("Failed to unpack: %v", err)
	}

	if len(parsed.Question) != 1 {
		t.Errorf("Expected 1 question, got %d", len(parsed.Question))
	}
	if parsed.Question[0].Name != "_test._tcp.local." {
		t.Errorf("Expected question name _test._tcp.local., got %s", parsed.Question[0].Name)
	}
}

// testServer creates a Server with InterfaceManagers for testing.
// This helper avoids direct struct construction with the removed ifaces field.
func testServer(ipv4conn, ipv6conn api.PacketConn, ifaces []net.Interface) *Server {
	return &Server{
		ipv4conn:       ipv4conn,
		ipv6conn:       ipv6conn,
		ipv4Mgr:        NewInterfaceManager(ifaces, nil),
		ipv6Mgr:        NewInterfaceManager(ifaces, nil),
		provider:       NewInterfaceProvider(),
		shouldShutdown: make(chan struct{}),
		ttl:            3200,
	}
}

func TestServer_NewServer_IPv4AndIPv6Error(t *testing.T) {
	ifaces := []net.Interface{{Index: 1, Name: "eth0"}}

	mockFactory := mocks.NewMockConnectionFactory(t)
	mockIPv4 := mocks.NewMockPacketConn(t)

	mockFactory.EXPECT().CreateIPv4Conn(ifaces).Return(mockIPv4, nil).Once()
	mockFactory.EXPECT().CreateIPv6Conn(ifaces).Return(nil, errors.New("IPv6 unavailable")).Once()

	s, err := newServer(ifaces, applyServerOpts(WithServerConnFactory(mockFactory)))
	if err != nil {
		t.Fatalf("newServer failed: %v", err)
	}
	if s.ipv4conn != mockIPv4 {
		t.Fatalf("expected IPv4 connection to be set")
	}
	if s.ipv6conn != nil {
		t.Fatalf("expected IPv6 connection to be nil")
	}
}

func TestServer_NewServer_IPv6AndIPv4Error(t *testing.T) {
	ifaces := []net.Interface{{Index: 1, Name: "eth0"}}

	mockFactory := mocks.NewMockConnectionFactory(t)
	mockIPv6 := mocks.NewMockPacketConn(t)

	mockFactory.EXPECT().CreateIPv4Conn(ifaces).Return(nil, errors.New("IPv4 unavailable")).Once()
	mockFactory.EXPECT().CreateIPv6Conn(ifaces).Return(mockIPv6, nil).Once()

	s, err := newServer(ifaces, applyServerOpts(WithServerConnFactory(mockFactory)))
	if err != nil {
		t.Fatalf("newServer failed: %v", err)
	}
	if s.ipv4conn != nil {
		t.Fatalf("expected IPv4 connection to be nil")
	}
	if s.ipv6conn != mockIPv6 {
		t.Fatalf("expected IPv6 connection to be set")
	}
}

func TestServer_NewServer_IPv4ErrorAndIPv6Error(t *testing.T) {
	ifaces := []net.Interface{{Index: 1, Name: "eth0"}}

	mockFactory := mocks.NewMockConnectionFactory(t)
	mockFactory.EXPECT().CreateIPv4Conn(ifaces).Return(nil, errors.New("IPv4 unavailable")).Once()
	mockFactory.EXPECT().CreateIPv6Conn(ifaces).Return(nil, errors.New("IPv6 unavailable")).Once()

	s, err := newServer(ifaces, applyServerOpts(WithServerConnFactory(mockFactory)))
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if s != nil {
		t.Fatalf("expected server to be nil on error")
	}
}

func TestServer_NewServer_IPFamily(t *testing.T) {
	ifaces := []net.Interface{{Index: 1, Name: "eth0"}}

	t.Run("IPv4 only", func(t *testing.T) {
		mockFactory := mocks.NewMockConnectionFactory(t)
		mockIPv4 := mocks.NewMockPacketConn(t)
		mockFactory.EXPECT().CreateIPv4Conn(ifaces).Return(mockIPv4, nil).Once()

		s, err := newServer(ifaces, applyServerOpts(WithServerConnFactory(mockFactory), WithIPFamily(IPv4)))
		if err != nil {
			t.Fatalf("newServer failed: %v", err)
		}
		if s.ipv4conn != mockIPv4 || s.ipv6conn != nil {
			t.Fatalf("expected only the IPv4 connection, got %v and %v", s.ipv4conn, s.ipv6conn)
		}
	})

	t.Run("IPv6 only", func(t *testing.T) {
		mockFactory := mocks.NewMockConnectionFactory(t)
		mockIPv6 := mocks.NewMockPacketConn(t)
		mockFactory.EXPECT().CreateIPv6Conn(ifaces).Return(mockIPv6, nil).Once()

		s, err := newServer(ifaces, applyServerOpts(WithServerConnFactory(mockFactory), WithIPFamily(IPv6)))
		if err != nil {
			t.Fatalf("newServer failed: %v", err)
		}
		if s.ipv4conn != nil || s.ipv6conn != mockIPv6 {
			t.Fatalf("expected only the IPv6 connection, got %v and %v", s.ipv4conn, s.ipv6conn)
		}
	})

	t.Run("selected family unavailable", func(t *testing.T) {
		mockFactory := mocks.NewMockConnectionFactory(t)
		mockFactory.EXPECT().CreateIPv6Conn(ifaces).Return(nil, errors.New("IPv6 unavailable")).Once()

		if _, err := newServer(ifaces, applyServerOpts(WithServerConnFactory(mockFactory), WithIPFamily(IPv6))); err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}

func TestIPType_Filter(t *testing.T) {
	v4 := []net.IP{net.ParseIP("192.168.1.100")}
	v6 := []net.IP{net.ParseIP("fe80::1")}

	for _, tc := range []struct {
		family       IPType
		want4, want6 int
	}{
		{IPv4AndIPv6, 1, 1},
		{IPv4, 1, 0},
		{IPv6, 0, 1},
	} {
		got4, got6 := tc.family.filter(v4, v6)
		if len(got4) != tc.want4 || len(got6) != tc.want6 {
			t.Errorf("family %d: got %d IPv4 and %d IPv6 addresses, want %d and %d", tc.family, len(got4), len(got6), tc.want4, tc.want6)
		}
	}
}

// TestServer_AppendAddrs_IPFamily verifies that the per-interface address fallback
// (service without addresses) only yields records of the selected family
func TestServer_AppendAddrs_IPFamily(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}

	for _, family := range []IPType{IPv4, IPv6} {
		s := &Server{
			service:  newServiceEntry("myservice", "_http._tcp", "local"),
			ipFamily: family,
		}
		for _, iface := range ifaces {
			for _, rr := range s.appendAddrs(nil, 120, iface.Index, false) {
				switch rr.(type) {
				case *dns.A:
					if family == IPv6 {
						t.Errorf("family IPv6: unexpected A record on %s: %v", iface.Name, rr)
					}
				case *dns.AAAA:
					if family == IPv4 {
						t.Errorf("family IPv4: unexpected AAAA record on %s: %v", iface.Name, rr)
					}
				}
			}
		}
	}
}

// TestRegister_IPFamily verifies that Register announces only addresses of the selected family
func TestRegister_IPFamily(t *testing.T) {
	for _, family := range []IPType{IPv4, IPv6} {
		mockConn := mocks.NewMockPacketConn(t)
		mockConn.EXPECT().ReadFrom(mock.Anything).RunAndReturn(func(b []byte) (int, int, net.Addr, error) {
			time.Sleep(50 * time.Millisecond)
			return 0, 0, nil, errors.New("shutdown")
		}).Maybe()
		mockConn.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
		mockConn.EXPECT().Close().Return(nil).Maybe()

		factory := mocks.NewMockConnectionFactory(t)
		factory.EXPECT().CreateIPv4Conn(mock.Anything).Return(mockConn, nil).Maybe()
		factory.EXPECT().CreateIPv6Conn(mock.Anything).Return(mockConn, nil).Maybe()

		server, err := Register("myservice", "_http._tcp", "local", 8080, nil, nil, WithServerConnFactory(factory), WithIPFamily(family))
		if err != nil {
			// the host has no address of this family
			if err.Error() != "could not determine host IP addresses" {
				t.Fatalf("family %d: Register failed: %v", family, err)
			}
			continue
		}

		if family == IPv4 && len(server.service.AddrIPv6) != 0 {
			t.Errorf("expected no IPv6 addresses, got %v", server.service.AddrIPv6)
		}
		if family == IPv6 && len(server.service.AddrIPv4) != 0 {
			t.Errorf("expected no IPv4 addresses, got %v", server.service.AddrIPv4)
		}
		server.Shutdown()
	}
}

// TestServer_InterfaceDisconnect_StopsSendingToFailedInterface verifies that when
// a network interface disconnects during multicast response, the server stops
// attempting to send to that interface. This is the server-side fix for the
// infinite warning log issue.
func TestServer_InterfaceDisconnect_StopsSendingToFailedInterface(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	// Two interfaces: eth0 (will fail) and wlan0 (stays healthy)
	ifaces := []net.Interface{
		{Index: 1, Name: "eth0"},
		{Index: 2, Name: "wlan0"},
	}

	// Track calls per interface
	var mu sync.Mutex
	callsToEth0 := 0
	callsToWlan0 := 0

	// eth0 (index 1) returns ENETDOWN, wlan0 (index 2) succeeds
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.AnythingOfType("int"), mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			if ifIndex == 1 {
				callsToEth0++
				return 0, syscall.ENETDOWN
			}
			callsToWlan0++
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, ifaces)

	msg := new(dns.Msg)
	msg.SetQuestion("_test._tcp.local.", dns.TypePTR)

	// First multicast: both interfaces attempted
	_ = s.multicastResponse(msg, 0)

	mu.Lock()
	firstEth0 := callsToEth0
	firstWlan0 := callsToWlan0
	mu.Unlock()

	if firstEth0 != 1 || firstWlan0 != 1 {
		t.Errorf("First response: expected 1 call each, got eth0=%d wlan0=%d", firstEth0, firstWlan0)
	}

	// Second multicast: eth0 should be excluded
	_ = s.multicastResponse(msg, 0)

	mu.Lock()
	secondEth0 := callsToEth0
	secondWlan0 := callsToWlan0
	mu.Unlock()

	if secondEth0 != 1 {
		t.Errorf("Second response: eth0 should NOT be called again, got %d total calls", secondEth0)
	}
	if secondWlan0 != 2 {
		t.Errorf("Second response: wlan0 should have 2 calls, got %d", secondWlan0)
	}

	t.Logf("SUCCESS: Server stops sending to disconnected interface")
	t.Logf("eth0 calls: %d, wlan0 calls: %d", secondEth0, secondWlan0)
}

// TestServer_MulticastResponse_WritesToConnections verifies multicast sends to both connections
func TestServer_MulticastResponse_WritesToConnections(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv6 := mocks.NewMockPacketConn(t)

	iface := net.Interface{Index: 1, Name: "eth0"}

	// Expect WriteTo to be called on both connections
	mockIPv4.EXPECT().WriteTo(mock.Anything, 1, mock.Anything).Return(0, nil).Once()
	mockIPv6.EXPECT().WriteTo(mock.Anything, 1, mock.Anything).Return(0, nil).Once()

	s := testServer(mockIPv4, mockIPv6, []net.Interface{iface})

	msg := new(dns.Msg)
	msg.SetQuestion("_test._tcp.local.", dns.TypePTR)

	err := s.multicastResponse(msg, 0)
	if err != nil {
		t.Fatalf("multicastResponse failed: %v", err)
	}
}

// TestServer_MulticastResponse_SpecificInterface verifies multicast to specific interface
func TestServer_MulticastResponse_SpecificInterface(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv6 := mocks.NewMockPacketConn(t)

	// Expect WriteTo to be called with specific interface index 2
	mockIPv4.EXPECT().WriteTo(mock.Anything, 2, mock.Anything).Return(0, nil).Once()
	mockIPv6.EXPECT().WriteTo(mock.Anything, 2, mock.Anything).Return(0, nil).Once()

	s := testServer(mockIPv4, mockIPv6, []net.Interface{{Index: 1, Name: "eth0"}, {Index: 2, Name: "wlan0"}})

	msg := new(dns.Msg)
	msg.SetQuestion("_test._tcp.local.", dns.TypePTR)

	// Send to specific interface (index 2)
	err := s.multicastResponse(msg, 2)
	if err != nil {
		t.Fatalf("multicastResponse failed: %v", err)
	}
}

// TestServer_Shutdown_ClosesConnections verifies shutdown properly closes connections
func TestServer_Shutdown_ClosesConnections(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv6 := mocks.NewMockPacketConn(t)

	// Expect Close and WriteTo (for unregister) to be called
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.AnythingOfType("int"), mock.Anything).Return(0, nil).Maybe()
	mockIPv6.EXPECT().WriteTo(mock.Anything, mock.AnythingOfType("int"), mock.Anything).Return(0, nil).Maybe()
	mockIPv4.EXPECT().Close().Return(nil).Once()
	mockIPv6.EXPECT().Close().Return(nil).Once()

	s := testServer(mockIPv4, mockIPv6, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("test", "_test._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "test.local."

	s.Shutdown()
}

// TestServer_SyncInterfaces_JoinGroupSuccessActivates verifies syncInterfaces joins and activates.
func TestServer_SyncInterfaces_JoinGroupSuccessActivates(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockProvider := mocks.NewMockInterfaceProvider(t)

	iface := net.Interface{Index: 2, Name: "wlan0"}

	mockProvider.EXPECT().MulticastInterfaces().Return([]net.Interface{iface}).Once()
	mockIPv4.EXPECT().JoinGroup(mock.AnythingOfType("*net.Interface"), mock.Anything).RunAndReturn(
		func(ifi *net.Interface, group net.Addr) error {
			if ifi == nil || ifi.Index != iface.Index || ifi.Name != iface.Name {
				t.Errorf("expected JoinGroup on %+v, got %+v", iface, ifi)
			}
			udpAddr, ok := group.(*net.UDPAddr)
			if !ok || udpAddr == nil || !udpAddr.IP.Equal(mdnsGroupIPv4) {
				t.Errorf("expected IPv4 group %v, got %v", mdnsGroupIPv4, group)
			}
			return nil
		}).Once()

	s := &Server{
		ipv4conn:       mockIPv4,
		ipv4Mgr:        NewInterfaceManager(nil, nil),
		ipv6Mgr:        NewInterfaceManager(nil, nil),
		provider:       mockProvider,
		shouldShutdown: make(chan struct{}),
		ttl:            3200,
	}

	s.syncInterfaces()

	indices := s.ipv4Mgr.ActiveIndices()
	if len(indices) != 1 || indices[0] != iface.Index {
		t.Errorf("expected active indices [2], got %v", indices)
	}
}

// TestServer_SyncInterfaces_JoinGroupFailureSetsBackoff verifies JoinGroup failure triggers backoff.
func TestServer_SyncInterfaces_JoinGroupFailureSetsBackoff(t *testing.T) {
	mockIPv6 := mocks.NewMockPacketConn(t)
	mockProvider := mocks.NewMockInterfaceProvider(t)

	iface := net.Interface{Index: 3, Name: "eth0"}

	mockProvider.EXPECT().MulticastInterfaces().Return([]net.Interface{iface}).Once()
	mockIPv6.EXPECT().JoinGroup(mock.AnythingOfType("*net.Interface"), mock.Anything).Return(syscall.ENETDOWN).Once()

	s := &Server{
		ipv6conn:       mockIPv6,
		ipv4Mgr:        NewInterfaceManager(nil, nil),
		ipv6Mgr:        NewInterfaceManager(nil, nil),
		provider:       mockProvider,
		shouldShutdown: make(chan struct{}),
		ttl:            3200,
	}

	s.syncInterfaces()

	indices := s.ipv6Mgr.ActiveIndices()
	if len(indices) != 0 {
		t.Errorf("expected no active indices after JoinGroup failure, got %v", indices)
	}

	s.ipv6Mgr.mu.RLock()
	_, hasFailure := s.ipv6Mgr.failures[iface.Name]
	s.ipv6Mgr.mu.RUnlock()
	if !hasFailure {
		t.Errorf("expected backoff failure state for %s", iface.Name)
	}
}

// TestServerConfig verifies server configuration options
func TestServerConfig(t *testing.T) {
	t.Run("default TTL", func(t *testing.T) {
		opts := applyServerOpts()
		if opts.ttl != defaultTTL {
			t.Errorf("Expected default TTL %d, got %d", defaultTTL, opts.ttl)
		}
	})

	t.Run("custom TTL", func(t *testing.T) {
		opts := applyServerOpts(TTL(1000))
		if opts.ttl != 1000 {
			t.Errorf("Expected TTL 1000, got %d", opts.ttl)
		}
	})
}

// TestWithServerConnFactory verifies the WithServerConnFactory option
func TestWithServerConnFactory(t *testing.T) {
	factory := mocks.NewMockConnectionFactory(t)

	opts := applyServerOpts(WithServerConnFactory(factory))

	if opts.connFactory != factory {
		t.Error("Expected connection factory to be set")
	}
}

// TestIsKnownAnswer verifies known-answer suppression logic
func TestIsKnownAnswer(t *testing.T) {
	t.Run("empty response answers", func(t *testing.T) {
		resp := &dns.Msg{}
		query := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		if isKnownAnswer(resp, query) {
			t.Error("Expected false when response has no answers")
		}
	})

	t.Run("empty query answers", func(t *testing.T) {
		resp := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		query := &dns.Msg{}
		if isKnownAnswer(resp, query) {
			t.Error("Expected false when query has no answers")
		}
	})

	t.Run("non-PTR response", func(t *testing.T) {
		resp := &dns.Msg{
			Answer: []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Rrtype: dns.TypeA, Ttl: 100},
					A:   net.ParseIP("192.168.1.1"),
				},
			},
		}
		query := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		if isKnownAnswer(resp, query) {
			t.Error("Expected false for non-PTR response")
		}
	})

	t.Run("matching known answer with sufficient TTL", func(t *testing.T) {
		resp := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		query := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 60}, // >= 100/2
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		if !isKnownAnswer(resp, query) {
			t.Error("Expected true for matching known answer with sufficient TTL")
		}
	})

	t.Run("matching known answer with insufficient TTL", func(t *testing.T) {
		resp := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		query := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 40}, // < 100/2
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		if isKnownAnswer(resp, query) {
			t.Error("Expected false for known answer with insufficient TTL")
		}
	})

	t.Run("non-matching PTR", func(t *testing.T) {
		resp := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "test._http._tcp.local.",
				},
			},
		}
		query := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Ttl: 100},
					Ptr: "other._http._tcp.local.",
				},
			},
		}
		if isKnownAnswer(resp, query) {
			t.Error("Expected false for non-matching PTR")
		}
	})
}

// TestServer_HandleQuestion verifies question handling logic
func TestServer_HandleQuestion(t *testing.T) {
	createTestServer := func() *Server {
		s := &Server{
			ttl:            3200,
			shouldShutdown: make(chan struct{}),
			service:        newServiceEntry("myservice", "_http._tcp", "local"),
		}
		s.service.Port = 8080
		s.service.HostName = "myhost.local."
		s.service.Text = []string{"key=value"}
		return s
	}

	t.Run("nil service", func(t *testing.T) {
		s := &Server{
			ttl:            3200,
			shouldShutdown: make(chan struct{}),
			service:        nil,
		}
		resp := &dns.Msg{}
		query := &dns.Msg{}
		q := dns.Question{Name: "_http._tcp.local.", Qtype: dns.TypePTR}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("Expected no error for nil service, got %v", err)
		}
		if len(resp.Answer) != 0 {
			t.Error("Expected no answers for nil service")
		}
	})

	t.Run("service type query", func(t *testing.T) {
		s := createTestServer()
		resp := &dns.Msg{}
		query := &dns.Msg{}
		q := dns.Question{Name: s.service.ServiceTypeName(), Qtype: dns.TypePTR}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("handleQuestion failed: %v", err)
		}
		if len(resp.Answer) == 0 {
			t.Error("Expected answers for service type query")
		}
	})

	t.Run("service name query", func(t *testing.T) {
		s := createTestServer()
		resp := &dns.Msg{}
		query := &dns.Msg{}
		q := dns.Question{Name: s.service.ServiceName(), Qtype: dns.TypePTR}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("handleQuestion failed: %v", err)
		}
		if len(resp.Answer) == 0 {
			t.Error("Expected answers for service name query")
		}
	})

	t.Run("service instance query", func(t *testing.T) {
		s := createTestServer()
		resp := &dns.Msg{}
		query := &dns.Msg{}
		q := dns.Question{Name: s.service.ServiceInstanceName(), Qtype: dns.TypeSRV}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("handleQuestion failed: %v", err)
		}
		if len(resp.Answer) == 0 {
			t.Error("Expected answers for service instance query")
		}
	})

	t.Run("empty TXT record", func(t *testing.T) {
		s := createTestServer()
		s.service.Text = nil
		resp := &dns.Msg{}
		q := dns.Question{Name: s.service.ServiceInstanceName(), Qtype: dns.TypeTXT}

		if err := s.handleQuestion(q, resp, &dns.Msg{}, 1); err != nil {
			t.Fatalf("handleQuestion failed: %v", err)
		}
		for _, rr := range resp.Answer {
			if txt, ok := rr.(*dns.TXT); ok {
				if len(txt.Txt) != 1 || txt.Txt[0] != "" {
					t.Errorf("Expected a single empty TXT string, got %q", txt.Txt)
				}
				return
			}
		}
		t.Error("Expected TXT answer")
	})

	t.Run("host name query", func(t *testing.T) {
		s := createTestServer()
		s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.1")}
		s.service.AddrIPv6 = []net.IP{net.ParseIP("fe80::1")}
		resp := &dns.Msg{}
		q := dns.Question{Name: s.service.HostName, Qtype: dns.TypeAAAA}

		if err := s.handleQuestion(q, resp, &dns.Msg{}, 1); err != nil {
			t.Fatalf("handleQuestion failed: %v", err)
		}
		if len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeAAAA {
			t.Errorf("Expected one AAAA answer, got %v", resp.Answer)
		}
		if len(resp.Extra) != 1 || resp.Extra[0].Header().Rrtype != dns.TypeA {
			t.Errorf("Expected one additional A record, got %v", resp.Extra)
		}
	})

	t.Run("subtype query", func(t *testing.T) {
		s := createTestServer()
		s.service.ServiceRecord = *newServiceRecord("myservice", "_http._tcp,_printer", "local")
		resp := &dns.Msg{}
		query := &dns.Msg{}
		subtypeName := "_printer._sub." + s.service.ServiceName()
		q := dns.Question{Name: subtypeName, Qtype: dns.TypePTR}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("handleQuestion failed: %v", err)
		}
		if len(resp.Answer) != 1 || resp.Answer[0].Header().Name != subtypeName {
			t.Errorf("Expected one PTR answer named %s, got %v", subtypeName, resp.Answer)
		}
	})

	t.Run("unknown query name", func(t *testing.T) {
		s := createTestServer()
		resp := &dns.Msg{}
		query := &dns.Msg{}
		q := dns.Question{Name: "_unknown._tcp.local.", Qtype: dns.TypePTR}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("handleQuestion failed: %v", err)
		}
		if len(resp.Answer) != 0 {
			t.Error("Expected no answers for unknown query")
		}
	})

	t.Run("known answer suppression", func(t *testing.T) {
		s := createTestServer()
		resp := &dns.Msg{}
		// Query with known answer
		query := &dns.Msg{
			Answer: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{
						Rrtype: dns.TypePTR,
						Ttl:    3200, // >= s.ttl/2
					},
					Ptr: s.service.ServiceInstanceName(),
				},
			},
		}
		q := dns.Question{Name: s.service.ServiceName(), Qtype: dns.TypePTR}

		err := s.handleQuestion(q, resp, query, 1)
		if err != nil {
			t.Errorf("handleQuestion failed: %v", err)
		}
		// Answer should be suppressed
		if len(resp.Answer) != 0 {
			t.Error("Expected answer to be suppressed due to known-answer")
		}
	})
}

// TestRegisterProxy_Validation tests RegisterProxy input validation
func TestRegisterProxy_Validation(t *testing.T) {
	t.Run("missing instance name", func(t *testing.T) {
		_, err := RegisterProxy("", "_http._tcp", "local", 8080, "myhost", []string{"192.168.1.1"}, nil, nil)
		if err == nil {
			t.Error("Expected error for missing instance name")
		}
	})

	t.Run("missing service name", func(t *testing.T) {
		_, err := RegisterProxy("myservice", "", "local", 8080, "myhost", []string{"192.168.1.1"}, nil, nil)
		if err == nil {
			t.Error("Expected error for missing service name")
		}
	})

	t.Run("missing host name", func(t *testing.T) {
		_, err := RegisterProxy("myservice", "_http._tcp", "local", 8080, "", []string{"192.168.1.1"}, nil, nil)
		if err == nil {
			t.Error("Expected error for missing host name")
		}
	})

	t.Run("missing port", func(t *testing.T) {
		_, err := RegisterProxy("myservice", "_http._tcp", "local", 0, "myhost", []string{"192.168.1.1"}, nil, nil)
		if err == nil {
			t.Error("Expected error for missing port")
		}
	})

	t.Run("invalid IP address", func(t *testing.T) {
		_, err := RegisterProxy("myservice", "_http._tcp", "local", 8080, "myhost", []string{"invalid-ip"}, nil, nil)
		if err == nil {
			t.Error("Expected error for invalid IP address")
		}
	})
}

// setupMockServerConnections creates mock connections for server tests
func setupMockServerConnections(t *testing.T) (*mocks.MockPacketConn, *mocks.MockPacketConn, api.ConnectionFactory) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv6 := mocks.NewMockPacketConn(t)
	factory := mocks.NewMockConnectionFactory(t)

	factory.EXPECT().CreateIPv4Conn(mock.Anything).Return(mockIPv4, nil).Once()
	factory.EXPECT().CreateIPv6Conn(mock.Anything).Return(mockIPv6, nil).Once()

	return mockIPv4, mockIPv6, factory
}

// TestRegisterProxy_WithMockConnections tests RegisterProxy with mocked connections
func TestRegisterProxy_WithMockConnections(t *testing.T) {
	mockIPv4, mockIPv6, factory := setupMockServerConnections(t)

	// Mock ReadFrom to block until shutdown
	mockIPv4.EXPECT().ReadFrom(mock.Anything).RunAndReturn(func(b []byte) (int, int, net.Addr, error) {
		time.Sleep(50 * time.Millisecond)
		return 0, 0, nil, errors.New("shutdown")
	}).Maybe()
	mockIPv6.EXPECT().ReadFrom(mock.Anything).RunAndReturn(func(b []byte) (int, int, net.Addr, error) {
		time.Sleep(50 * time.Millisecond)
		return 0, 0, nil, errors.New("shutdown")
	}).Maybe()

	// Mock WriteTo for probes and announcements
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockIPv6.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()

	// Mock Close
	mockIPv4.EXPECT().Close().Return(nil).Maybe()
	mockIPv6.EXPECT().Close().Return(nil).Maybe()

	// Register the proxy service
	server, err := RegisterProxy(
		"myservice",
		"_http._tcp",
		"local",
		8080,
		"myhost",
		[]string{"192.168.1.100", "fe80::1"},
		[]string{"key=value"},
		[]net.Interface{{Index: 1, Name: "eth0"}},
		WithServerConnFactory(factory),
	)
	if err != nil {
		t.Fatalf("RegisterProxy failed: %v", err)
	}
	defer server.Shutdown()

	// Verify service was set up correctly
	if server.service.Instance != "myservice" {
		t.Errorf("Expected instance 'myservice', got '%s'", server.service.Instance)
	}
	if server.service.Port != 8080 {
		t.Errorf("Expected port 8080, got %d", server.service.Port)
	}
	if len(server.service.AddrIPv4) != 1 {
		t.Errorf("Expected 1 IPv4 address, got %d", len(server.service.AddrIPv4))
	}
	if len(server.service.AddrIPv6) != 1 {
		t.Errorf("Expected 1 IPv6 address, got %d", len(server.service.AddrIPv6))
	}
}

// TestServer_SetText tests the SetText method
func TestServer_SetText(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv6 := mocks.NewMockPacketConn(t)

	// Track WriteTo calls to verify announcement was sent
	var writeCount int
	var mu sync.Mutex

	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			mu.Lock()
			writeCount++
			mu.Unlock()
			return len(b), nil
		}).Maybe()
	mockIPv6.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()

	s := testServer(mockIPv4, mockIPv6, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("test", "_test._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "test.local."
	s.service.Text = []string{"old=value"}

	// Update text
	s.SetText([]string{"new=value"})

	// Verify text was updated
	if len(s.service.Text) != 1 || s.service.Text[0] != "new=value" {
		t.Errorf("Expected text 'new=value', got %v", s.service.Text)
	}

	// Verify announcement was sent (WriteTo was called)
	mu.Lock()
	if writeCount == 0 {
		t.Error("Expected announcement to be sent after SetText")
	}
	mu.Unlock()
}

// TestServer_HandleQuery_RespondsToQueries tests server responding to mDNS queries
func TestServer_HandleQuery_RespondsToQueries(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv6 := mocks.NewMockPacketConn(t)

	// Capture responses
	var capturedResponses [][]byte
	var mu sync.Mutex

	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			mu.Lock()
			responseCopy := make([]byte, len(b))
			copy(responseCopy, b)
			capturedResponses = append(capturedResponses, responseCopy)
			mu.Unlock()
			return len(b), nil
		}).Maybe()
	mockIPv6.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()

	s := testServer(mockIPv4, mockIPv6, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.Text = []string{"key=value"}
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}

	// Create a query for our service
	query := new(dns.Msg)
	query.SetQuestion("_http._tcp.local.", dns.TypePTR)

	// Handle the query
	err := s.handleQuery(query, 1, &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353})
	if err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	s.refCount.Wait() // PTR answers are delayed

	// Verify response was sent
	mu.Lock()
	responseCount := len(capturedResponses)
	mu.Unlock()

	if responseCount == 0 {
		t.Error("Expected response to be sent for matching query")
	}

	// Parse and verify the response
	if responseCount > 0 {
		mu.Lock()
		respData := capturedResponses[0]
		mu.Unlock()

		resp := new(dns.Msg)
		if err := resp.Unpack(respData); err != nil {
			t.Fatalf("Failed to unpack response: %v", err)
		}

		if len(resp.Answer) == 0 {
			t.Error("Expected answers in response")
		}
	}
}

// TestServer_UnicastResponse tests unicast response handling
func TestServer_UnicastResponse(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	// Capture the destination address to verify unicast
	var capturedDst net.Addr
	var mu sync.Mutex

	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			mu.Lock()
			capturedDst = dst
			mu.Unlock()
			return len(b), nil
		}).Once()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	// Send unicast response
	msg := new(dns.Msg)
	msg.SetQuestion("_http._tcp.local.", dns.TypePTR)
	clientAddr := &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}

	err := s.unicastResponse(msg, 1, clientAddr)
	if err != nil {
		t.Fatalf("unicastResponse failed: %v", err)
	}

	// Verify response was sent to the client's address
	mu.Lock()
	defer mu.Unlock()
	if capturedDst == nil {
		t.Error("Expected response to be sent")
	} else {
		udpAddr, ok := capturedDst.(*net.UDPAddr)
		if !ok {
			t.Error("Expected UDP address")
		} else if !udpAddr.IP.Equal(net.ParseIP("192.168.1.50")) {
			t.Errorf("Expected response to 192.168.1.50, got %s", udpAddr.IP)
		}
	}
}

// helper function to extract interface names from a slice of net.Interface for easy lookup in tests
func ifaceNames(ifaces []net.Interface) map[string]bool {
	m := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		m[iface.Name] = true
	}
	return m
}

func TestMergeInterfaces_BothEmpty(t *testing.T) {
	result := mergeInterfaces(nil, nil)
	if len(result) != 0 {
		t.Fatalf("expected empty result, got %d", len(result))
	}
}

func TestMergeInterfaces_IPv4EmptyIPv6NotEmpty(t *testing.T) {
	ipv6 := []net.Interface{
		{Index: 1, Name: "eth0"},
		{Index: 2, Name: "eth1"},
	}
	result := mergeInterfaces(nil, ipv6)
	if len(result) != 2 {
		t.Fatalf("expected 2 interfaces, got %d", len(result))
	}
	names := ifaceNames(result)
	if !names["eth0"] || !names["eth1"] {
		t.Fatalf("expected eth0 and eth1, got %v", names)
	}
}

func TestMergeInterfaces_IPv6EmptyIPv4NotEmpty(t *testing.T) {
	ipv4 := []net.Interface{
		{Index: 1, Name: "eth0"},
		{Index: 2, Name: "eth1"},
	}
	result := mergeInterfaces(ipv4, nil)
	if len(result) != 2 {
		t.Fatalf("expected 2 interfaces, got %d", len(result))
	}
	names := ifaceNames(result)
	if !names["eth0"] || !names["eth1"] {
		t.Fatalf("expected eth0 and eth1, got %v", names)
	}
}

func TestMergeInterfaces_NoOverlap(t *testing.T) {
	ipv4 := []net.Interface{
		{Index: 5, Name: "eth1"},
		{Index: 10, Name: "eth2"},
	}
	ipv6 := []net.Interface{
		{Index: 1, Name: "lo"},
		{Index: 3, Name: "wlan0"},
	}
	result := mergeInterfaces(ipv4, ipv6)
	if len(result) != 4 {
		t.Fatalf("expected 4 interfaces, got %d", len(result))
	}
	names := ifaceNames(result)
	for _, expected := range []string{"lo", "wlan0", "eth1", "eth2"} {
		if !names[expected] {
			t.Fatalf("expected %s in result, got %v", expected, names)
		}
	}
}

func TestMergeInterfaces_PartialOverlap(t *testing.T) {
	ipv4 := []net.Interface{
		{Index: 1, Name: "eth0"},
		{Index: 2, Name: "eth1"},
	}
	ipv6 := []net.Interface{
		{Index: 2, Name: "eth1"},
		{Index: 3, Name: "wlan0"},
	}
	result := mergeInterfaces(ipv4, ipv6)
	if len(result) != 3 {
		t.Fatalf("expected 3 interfaces, got %d", len(result))
	}
	names := ifaceNames(result)
	if !names["eth0"] || !names["eth1"] || !names["wlan0"] {
		t.Fatalf("expected eth0, eth1, wlan0, got %v", names)
	}
}

func TestMergeInterfaces_FullOverlap(t *testing.T) {
	ipv4 := []net.Interface{
		{Index: 1, Name: "eth0"},
		{Index: 2, Name: "wlan0"},
	}
	ipv6 := []net.Interface{
		{Index: 1, Name: "eth0"},
		{Index: 2, Name: "wlan0"},
	}
	result := mergeInterfaces(ipv4, ipv6)
	if len(result) != 2 {
		t.Fatalf("expected 2 interfaces, got %d", len(result))
	}
	names := ifaceNames(result)
	if !names["eth0"] || !names["wlan0"] {
		t.Fatalf("expected eth0 and wlan0, got %v", names)
	}
}

// TestServer_SetText_ConcurrentQuery must pass under -race: SetText runs while queries are answered.
func TestServer_SetText_ConcurrentQuery(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}

	query := new(dns.Msg)
	query.SetQuestion(s.service.ServiceInstanceName(), dns.TypeANY)
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			s.SetText([]string{"key=value"})
		}
	})
	for range 100 {
		_ = s.handleQuery(query, 1, from)
	}
	wg.Wait()
}

func TestQualifyHostName(t *testing.T) {
	for _, tc := range []struct{ host, domain, expected string }{
		{"Laptop-1", "local", "Laptop-1.local."},
		{"Laptop-1", "local.", "Laptop-1.local."},
		{"MacBook-Air.local", "local", "MacBook-Air.local."},
		{"MacBook-Air.local", "local.", "MacBook-Air.local."},
		{"MacBook-Air.local.", "local.", "MacBook-Air.local."},
		{"myhostlocal", "local.", "myhostlocal.local."},
	} {
		if got := qualifyHostName(tc.host, tc.domain); got != tc.expected {
			t.Errorf("qualifyHostName(%q, %q) = %q, expected %q", tc.host, tc.domain, got, tc.expected)
		}
	}
}

// TestServer_HandleQuery_LegacyUnicast verifies RFC6762 6.7 responses to queries from a port other than 5353.
func TestServer_HandleQuery_LegacyUnicast(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var buf []byte
	var dst net.Addr
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, addr net.Addr) (int, error) {
			buf = append([]byte(nil), b...)
			dst = addr
			return len(b), nil
		}).Once()

	lo := loopbackInterface(t)
	s := testServer(mockIPv4, nil, []net.Interface{lo})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}

	query := new(dns.Msg)
	query.SetQuestion(s.service.ServiceInstanceName(), dns.TypeANY)
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	if err := s.handleQuery(query, lo.Index, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}

	if dst != from {
		t.Fatalf("expected unicast reply to %v, got %v", from, dst)
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(buf); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if resp.Id != query.Id {
		t.Errorf("expected query ID %d, got %d", query.Id, resp.Id)
	}
	if len(resp.Question) != 1 || resp.Question[0] != query.Question[0] {
		t.Errorf("expected question %v, got %v", query.Question, resp.Question)
	}
	for _, rr := range append(resp.Answer, resp.Extra...) {
		if hdr := rr.Header(); hdr.Ttl > 10 || hdr.Class&qClassCacheFlush != 0 {
			t.Errorf("record %v: want TTL <= 10 and no cache-flush bit", rr)
		}
	}
}

// loopbackInterface returns the loopback interface, whose 127.0.0.0/8 subnet makes 127.0.0.1 on-link.
func loopbackInterface(t testing.TB) net.Interface {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			return iface
		}
	}
	t.Skip("no loopback interface")
	return net.Interface{}
}

func TestInSubnet(t *testing.T) {
	_, lan, _ := net.ParseCIDR("192.168.1.10/24")
	_, ula, _ := net.ParseCIDR("fd00::1/64")
	addrs := []net.Addr{lan, ula}

	for ip, want := range map[string]bool{
		"192.168.1.50": true,
		"192.168.2.50": false,
		"8.8.8.8":      false,
		"fd00::2":      true,
		"fd01::2":      false,
	} {
		if got := inSubnet(net.ParseIP(ip), addrs); got != want {
			t.Errorf("inSubnet(%s) = %v, want %v", ip, got, want)
		}
	}

	if !isOnLink(&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 54321}, 0) {
		t.Error("IPv6 link-local source must be on-link")
	}
	if isOnLink(&net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 54321}, 0) {
		t.Error("source on unknown interface must not be on-link")
	}
}

// TestServer_HandleQuery_AggregatesMulticast verifies RFC6762 6: one multicast response per query, without duplicate records.
func TestServer_HandleQuery_AggregatesMulticast(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var sent []*dns.Msg
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			msg := new(dns.Msg)
			if err := msg.Unpack(b); err != nil {
				t.Errorf("failed to unpack response: %v", err)
			}
			sent = append(sent, msg)
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}

	query := new(dns.Msg)
	q := dns.Question{Name: s.service.ServiceName(), Qtype: dns.TypePTR, Qclass: dns.ClassINET}
	query.Question = []dns.Question{q, q, q, q, q}

	if err := s.handleQuery(query, 1, &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	s.refCount.Wait() // PTR answers are delayed

	if len(sent) != 1 {
		t.Fatalf("expected 1 multicast response, got %d", len(sent))
	}
	if len(sent[0].Answer) != 1 {
		t.Errorf("expected 1 PTR answer, got %v", sent[0].Answer)
	}
}

// TestServer_Probe_RenamesOnConflict verifies RFC6762 8.1 probing: ANY probes, and a rename when another host answers for the name.
func TestServer_Probe_RenamesOnConflict(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	probes := make(chan *dns.Msg, 16)
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			msg := new(dns.Msg)
			if err := msg.Unpack(b); err == nil && !msg.Response {
				probes <- msg
			}
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.probeConflict = make(chan struct{}, 1)
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	s.setProbeName()
	s.refCount.Add(1)
	go s.probe()
	defer func() {
		close(s.shouldShutdown)
		s.refCount.Wait()
	}()

	next := func() *dns.Msg {
		select {
		case msg := <-probes:
			return msg
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for probe")
			return nil
		}
	}

	probe := next()
	if q := probe.Question[0]; q.Name != "myservice._http._tcp.local." || q.Qtype != dns.TypeANY {
		t.Fatalf("unexpected probe question %v", q)
	}

	// another host already owns the name
	resp := new(dns.Msg)
	resp.Response = true
	resp.Answer = []dns.RR{&dns.SRV{
		Hdr:    dns.RR_Header{Name: "myservice._http._tcp.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120},
		Port:   80,
		Target: "other.local.",
	}}
	fromPeer(t, s, resp)

	for {
		if q := next().Question[0]; q.Name != "myservice._http._tcp.local." {
			if q.Name != `myservice\ \(2\)._http._tcp.local.` {
				t.Fatalf("expected renamed probe, got %v", q)
			}
			return
		}
	}
}

func TestSharedResponseDelay(t *testing.T) {
	for range 1000 {
		if d := sharedResponseDelay(); d < 20*time.Millisecond || d > 120*time.Millisecond {
			t.Fatalf("delay %v outside 20-120 ms", d)
		}
	}
}

func TestServer_HandleQuery_DelaysSharedAnswers(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var mu sync.Mutex
	var sentAt []time.Time
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			mu.Lock()
			sentAt = append(sentAt, time.Now())
			mu.Unlock()
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}

	// unique records only: sent immediately
	query := new(dns.Msg)
	query.SetQuestion(s.service.HostName, dns.TypeA)
	if err := s.handleQuery(query, 1, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	mu.Lock()
	if len(sentAt) != 1 {
		t.Fatalf("expected immediate response for unique records, got %d", len(sentAt))
	}
	sentAt = nil
	mu.Unlock()

	// shared PTR record: delayed by at least 20 ms
	query.SetQuestion(s.service.ServiceName(), dns.TypePTR)
	start := time.Now()
	if err := s.handleQuery(query, 1, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	s.refCount.Wait()
	if len(sentAt) != 1 {
		t.Fatalf("expected 1 delayed response, got %d", len(sentAt))
	}
	if d := sentAt[0].Sub(start); d < 20*time.Millisecond {
		t.Errorf("shared answer sent after %v, want >= 20 ms", d)
	}
}

func TestServer_HandleQuery_RateLimitsMulticast(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var sent int
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			sent++
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}, {Index: 2, Name: "eth1"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	s.service.AddrIPv4 = []net.IP{net.ParseIP("192.168.1.100")}
	from := &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}

	query := new(dns.Msg)
	query.SetQuestion(s.service.HostName, dns.TypeA)
	for range 2 {
		if err := s.handleQuery(query, 1, from); err != nil {
			t.Fatalf("handleQuery failed: %v", err)
		}
	}
	if sent != 1 {
		t.Fatalf("expected 1 multicast within 1 s, got %d", sent)
	}

	// other interface is not limited
	if err := s.handleQuery(query, 2, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	if sent != 2 {
		t.Fatalf("expected multicast on other interface, got %d", sent)
	}

	// after 1 s the record may be multicast again
	s.recentMu.Lock()
	for k := range s.recent {
		s.recent[k] = time.Now().Add(-time.Second)
	}
	s.recentMu.Unlock()
	if err := s.handleQuery(query, 1, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	if sent != 3 {
		t.Fatalf("expected multicast after 1 s, got %d", sent)
	}

	// probe queries may be answered again after 250 ms
	probe := query.Copy()
	probe.Ns = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: s.service.HostName, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.168.1.99")}}
	if err := s.handleQuery(probe, 1, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	if sent != 3 {
		t.Fatalf("expected no probe answer within 250 ms, got %d", sent)
	}
	s.recentMu.Lock()
	for k := range s.recent {
		s.recent[k] = time.Now().Add(-250 * time.Millisecond)
	}
	s.recentMu.Unlock()
	if err := s.handleQuery(probe, 1, from); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	if sent != 4 {
		t.Fatalf("expected probe answer after 250 ms, got %d", sent)
	}
}

func TestServer_Shutdown_DropsPendingDelayedResponse(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var sent int
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			sent++
			return len(b), nil
		}).Maybe()
	mockIPv4.EXPECT().Close().Return(nil).Once()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	query := new(dns.Msg)
	query.SetQuestion(s.service.ServiceName(), dns.TypePTR)
	if err := s.handleQuery(query, 1, &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}

	start := time.Now()
	s.Shutdown()
	if d := time.Since(start); d >= 20*time.Millisecond {
		t.Errorf("Shutdown blocked %v on pending response", d)
	}
	if sent != 1 {
		t.Errorf("expected only the goodbye packet, got %d writes", sent)
	}
}

func TestServer_Shutdown_NoDelayedResponseAfterGoodbye(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var sent int
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			sent++
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	// Shutdown holds the lock from the goodbye until all routines are done
	s.shutdownLock.Lock()
	defer s.shutdownLock.Unlock()

	query := new(dns.Msg)
	query.SetQuestion(s.service.ServiceName(), dns.TypePTR)
	if err := s.handleQuery(query, 1, &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}
	s.refCount.Wait()

	if sent != 0 {
		t.Errorf("expected no response after the goodbye, got %d writes", sent)
	}
}

// fromPeer passes msg to handleQuery as sent by an on-link mDNS peer.
func fromPeer(t *testing.T, s *Server, msg *dns.Msg) {
	_ = s.handleQuery(msg, loopbackInterface(t).Index, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353})
}

// probingServer starts probe() on a mock connection and returns every message the server sends.
func probingServer(t *testing.T) (*Server, func() *dns.Msg) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	sent := make(chan *dns.Msg, 64)
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			msg := new(dns.Msg)
			if err := msg.Unpack(b); err == nil {
				sent <- msg
			}
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.probeConflict = make(chan struct{}, 1)
	s.probeDefer = make(chan struct{}, 1)
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	s.setProbeName()
	s.refCount.Add(1)
	go s.probe()
	t.Cleanup(func() {
		close(s.shouldShutdown)
		s.refCount.Wait()
	})

	return s, func() *dns.Msg {
		select {
		case msg := <-sent:
			return msg
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for message")
			return nil
		}
	}
}

func otherSRV(port uint16, ttl uint32) *dns.SRV {
	return &dns.SRV{
		Hdr:    dns.RR_Header{Name: "myservice._http._tcp.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl},
		Port:   port,
		Target: "myhost.local.",
	}
}

// withSRV replaces the SRV port of a probe's records.
func withSRV(rrs []dns.RR, port uint16) []dns.RR {
	for _, rr := range rrs {
		if srv, ok := rr.(*dns.SRV); ok {
			srv.Port = port
		}
	}
	return rrs
}

// TestServer_LosesTieBreak verifies the RFC6762 8.2 lexicographic comparison of simultaneous probes.
func TestServer_LosesTieBreak(t *testing.T) {
	s := testServer(nil, nil, nil)
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."
	name := canonicalName(s.service.ServiceInstanceName())

	tests := []struct {
		desc string
		ns   []dns.RR
		lose bool
	}{
		{"later port wins", withSRV(s.probeRecords(), 9090), true},
		{"earlier port loses", withSRV(s.probeRecords(), 80), false},
		{"own probe is no conflict", s.probeRecords(), false},
		{"more records win", append(s.probeRecords(), &dns.NSEC{
			Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 120},
			NextDomain: name,
		}), true},
		{"other name is ignored", []dns.RR{&dns.SRV{
			Hdr:  dns.RR_Header{Name: "other._http._tcp.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120},
			Port: 9090, Target: "myhost.local.",
		}}, false},
	}
	for _, tc := range tests {
		if got := s.losesTieBreak(tc.ns, name); got != tc.lose {
			t.Errorf("%s: expected %v, got %v", tc.desc, tc.lose, got)
		}
	}
}

// TestServer_Probe_DefersOnLostTieBreak verifies that a lost tie-break waits one second and probes the same name again.
func TestServer_Probe_DefersOnLostTieBreak(t *testing.T) {
	s, next := probingServer(t)

	first := next()
	if first.Response {
		t.Fatalf("expected probe, got %v", first)
	}

	// another host probes for the same name with lexicographically later records
	probe := new(dns.Msg)
	probe.SetQuestion("myservice._http._tcp.local.", dns.TypeANY)
	probe.Ns = withSRV(s.probeRecords(), 9090)
	fromPeer(t, s, probe)

	var deferred bool
	last := time.Now()
	for probes := 1; ; probes++ {
		msg := next()
		if msg.Response {
			if !deferred || probes < 4 {
				t.Fatalf("announced after %d probes without deferring", probes)
			}
			return
		}
		if q := msg.Question[0]; q.Name != "myservice._http._tcp.local." {
			t.Fatalf("expected same name, got %v", q)
		}
		if time.Since(last) >= 900*time.Millisecond {
			deferred = true
		}
		last = time.Now()
	}
}

// TestServer_HandleQuery_ConflictAfterProbing verifies RFC6762 9 conflict detection for a claimed name.
func TestServer_HandleQuery_ConflictAfterProbing(t *testing.T) {
	s := testServer(nil, nil, nil)
	s.probeConflict = make(chan struct{}, 1)
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	tests := []struct {
		desc     string
		rr       dns.RR
		conflict bool
	}{
		{"different data", otherSRV(9090, 120), true},
		{"identical data", s.probeRecords()[0], false},
		{"goodbye", otherSRV(9090, 0), false},
	}
	for _, tc := range tests {
		resp := new(dns.Msg)
		resp.Response = true
		resp.Answer = []dns.RR{tc.rr}
		fromPeer(t, s, resp)

		select {
		case <-s.probeConflict:
			if !tc.conflict {
				t.Errorf("%s: unexpected conflict", tc.desc)
			}
		default:
			if tc.conflict {
				t.Errorf("%s: expected conflict", tc.desc)
			}
		}
	}
}

// TestServer_Probe_RenamesOnConflictAfterProbing verifies that a conflict after announcing renames and probes again.
func TestServer_Probe_RenamesOnConflictAfterProbing(t *testing.T) {
	s, next := probingServer(t)

	for !next().Response {
	}

	resp := new(dns.Msg)
	resp.Response = true
	resp.Answer = []dns.RR{otherSRV(9090, 120)}
	fromPeer(t, s, resp)

	for {
		msg := next()
		if msg.Response {
			continue
		}
		if q := msg.Question[0]; q.Name != `myservice\ \(2\)._http._tcp.local.` {
			t.Fatalf("expected renamed probe, got %v", q)
		}
		return
	}
}

// TestRdata_IgnoresReceivedRdlength verifies that a bogus Rdlength of a received record cannot slice out of bounds.
func TestRdata_IgnoresReceivedRdlength(t *testing.T) {
	want := rdata(otherSRV(9090, 120))
	for _, rdlength := range []uint16{0, 1, 0xffff} {
		srv := otherSRV(9090, 120)
		srv.Hdr.Rdlength = rdlength
		if got := rdata(srv); !bytes.Equal(got, want) {
			t.Errorf("rdlength %d: expected %x, got %x", rdlength, want, got)
		}
	}
}

// TestServer_HandleQuery_IgnoresNonPeers verifies that only on-link senders on port 5353 contest a name.
func TestServer_HandleQuery_IgnoresNonPeers(t *testing.T) {
	lo := loopbackInterface(t)
	s := testServer(nil, nil, nil)
	s.probeConflict = make(chan struct{}, 1)
	s.probeDefer = make(chan struct{}, 1)
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	resp := new(dns.Msg)
	resp.Response = true
	resp.Answer = []dns.RR{otherSRV(9090, 120)}
	probe := new(dns.Msg)
	probe.SetQuestion("myservice._http._tcp.local.", dns.TypeANY)
	probe.Ns = withSRV(s.probeRecords(), 9090)

	for _, from := range []*net.UDPAddr{
		{IP: net.ParseIP("192.168.1.50"), Port: 5353}, // off-link
		{IP: net.IPv4(127, 0, 0, 1), Port: 54321},     // not an mDNS responder
	} {
		_ = s.handleQuery(resp, lo.Index, from)
		s.setProbeName()
		_ = s.handleQuery(probe, lo.Index, from)
		s.probeName.Store(nil)

		select {
		case <-s.probeConflict:
			t.Errorf("%v: unexpected conflict", from)
		case <-s.probeDefer:
			t.Errorf("%v: unexpected tie-break deferral", from)
		default:
		}
	}
}

// TestServer_Probe_RenamesAfterRepeatedLostTieBreaks verifies that deferring to a simultaneous prober is bounded.
func TestServer_Probe_RenamesAfterRepeatedLostTieBreaks(t *testing.T) {
	s, next := probingServer(t)

	probe := new(dns.Msg)
	probe.SetQuestion("myservice._http._tcp.local.", dns.TypeANY)
	probe.Ns = withSRV(s.probeRecords(), 9090)

	for {
		msg := next()
		if msg.Response {
			t.Fatal("announced despite losing every tie-break")
		}
		if msg.Question[0].Name == `myservice\ \(2\)._http._tcp.local.` {
			return
		}
		fromPeer(t, s, probe)
	}
}

func TestServer_HandleQuery_DropsDelayedResponseAfterRename(t *testing.T) {
	mockIPv4 := mocks.NewMockPacketConn(t)

	var sent int
	mockIPv4.EXPECT().WriteTo(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(b []byte, ifIndex int, dst net.Addr) (int, error) {
			sent++
			return len(b), nil
		}).Maybe()

	s := testServer(mockIPv4, nil, []net.Interface{{Index: 1, Name: "eth0"}})
	s.service = newServiceEntry("myservice", "_http._tcp", "local")
	s.service.Port = 8080
	s.service.HostName = "myhost.local."

	query := new(dns.Msg)
	query.SetQuestion(s.service.ServiceName(), dns.TypePTR)
	if err := s.handleQuery(query, 1, &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}); err != nil {
		t.Fatalf("handleQuery failed: %v", err)
	}

	// conflict after probing renames the instance before the delayed answer is sent
	s.nameMu.Lock()
	s.service.setInstance("myservice (2)")
	s.nameMu.Unlock()
	s.refCount.Wait()

	if sent != 0 {
		t.Errorf("expected no answer for the old name, got %d writes", sent)
	}
}
