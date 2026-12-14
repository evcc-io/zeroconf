package zeroconf

import (
	"bytes"
	"cmp"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evcc-io/zeroconf/v3/api"
	"github.com/miekg/dns"
)

const (
	// Number of Multicast responses sent for a query message (default: 1 < x < 9)
	multicastRepetitions = 2

	// Number of lost probe tie-breaks before the name is treated as taken
	maxProbeDeferrals = 3
)

var defaultTTL uint32 = 3200

type serverOpts struct {
	ttl         uint32
	ipFamily    IPType
	connFactory api.ConnectionFactory
	provider    api.InterfaceProvider
}

func applyServerOpts(options ...ServerOption) serverOpts {
	// Apply default configuration and load supplied options.
	var conf = serverOpts{
		ttl:      defaultTTL,
		ipFamily: IPv4AndIPv6,
	}
	for _, o := range options {
		if o != nil {
			o(&conf)
		}
	}
	return conf
}

// ServerOption fills the option struct.
type ServerOption func(*serverOpts)

// TTL sets the TTL for DNS replies.
func TTL(ttl uint32) ServerOption {
	return func(o *serverOpts) {
		o.ttl = ttl
	}
}

// WithIPFamily selects the IP stack (IPv4, IPv6, or both) the server uses.
// The server only opens the multicast socket of a selected family, and
// Register only announces interface addresses of a selected family.
// Addresses passed to RegisterProxy are announced as given.
// A value that selects neither family makes registration fail.
func WithIPFamily(t IPType) ServerOption {
	return func(o *serverOpts) {
		o.ipFamily = t
	}
}

// WithServerConnFactory sets a custom connection factory for the server.
// This is primarily useful for testing with mock connections.
func WithServerConnFactory(factory api.ConnectionFactory) ServerOption {
	return func(o *serverOpts) {
		o.connFactory = factory
	}
}

// WithServerInterfaceProvider sets a custom interface provider for the server.
// This is primarily useful for testing with mock interface lists.
func WithServerInterfaceProvider(provider api.InterfaceProvider) ServerOption {
	return func(o *serverOpts) {
		o.provider = provider
	}
}

// Register a service by given arguments. This call will take the system's hostname
// and lookup IP by that hostname.
func Register(instance, service, domain string, port int, text []string, ifaces []net.Interface, opts ...ServerOption) (*Server, error) {
	entry := newServiceEntry(instance, service, domain)
	entry.Port = port
	entry.Text = text

	if entry.Instance == "" {
		return nil, fmt.Errorf("missing service instance name")
	}
	if entry.Service == "" {
		return nil, fmt.Errorf("missing service name")
	}
	if entry.Domain == "" {
		entry.Domain = "local."
	}
	if entry.Port == 0 {
		return nil, fmt.Errorf("missing port")
	}

	var err error
	if entry.HostName == "" {
		entry.HostName, err = os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("could not determine host")
		}
	}

	entry.HostName = qualifyHostName(entry.HostName, entry.Domain)

	if len(ifaces) == 0 {
		ifaces = NewInterfaceProvider().MulticastInterfaces()
	}

	conf := applyServerOpts(opts...)

	for _, iface := range ifaces {
		v4, v6 := conf.ipFamily.filter(addrsForInterface(&iface))
		entry.AddrIPv4 = append(entry.AddrIPv4, v4...)
		entry.AddrIPv6 = append(entry.AddrIPv6, v6...)
	}

	if entry.AddrIPv4 == nil && entry.AddrIPv6 == nil {
		return nil, fmt.Errorf("could not determine host IP addresses")
	}

	s, err := newServer(ifaces, conf)
	if err != nil {
		return nil, err
	}

	s.service = entry
	s.start()

	return s, nil
}

// RegisterProxy registers a service proxy. This call will skip the hostname/IP lookup and
// will use the provided values.
func RegisterProxy(instance, service, domain string, port int, host string, ips []string, text []string, ifaces []net.Interface, opts ...ServerOption) (*Server, error) {
	entry := newServiceEntry(instance, service, domain)
	entry.Port = port
	entry.Text = text
	entry.HostName = host

	if entry.Instance == "" {
		return nil, fmt.Errorf("missing service instance name")
	}
	if entry.Service == "" {
		return nil, fmt.Errorf("missing service name")
	}
	if entry.HostName == "" {
		return nil, fmt.Errorf("missing host name")
	}
	if entry.Domain == "" {
		entry.Domain = "local"
	}
	if entry.Port == 0 {
		return nil, fmt.Errorf("missing port")
	}

	entry.HostName = qualifyHostName(entry.HostName, entry.Domain)

	for _, ip := range ips {
		ipAddr := net.ParseIP(ip)
		if ipAddr == nil {
			return nil, fmt.Errorf("failed to parse given IP: %v", ip)
		} else if ipv4 := ipAddr.To4(); ipv4 != nil {
			entry.AddrIPv4 = append(entry.AddrIPv4, ipAddr)
		} else if ipv6 := ipAddr.To16(); ipv6 != nil {
			entry.AddrIPv6 = append(entry.AddrIPv6, ipAddr)
		} else {
			return nil, fmt.Errorf("the IP is neither IPv4 nor IPv6: %#v", ipAddr)
		}
	}

	if len(ifaces) == 0 {
		ifaces = NewInterfaceProvider().MulticastInterfaces()
	}

	s, err := newServer(ifaces, applyServerOpts(opts...))
	if err != nil {
		return nil, err
	}

	s.service = entry
	s.start()

	return s, nil
}

// qualifyHostName returns host as fully qualified name in domain, e.g. "foo.local.".
// os.Hostname() on macOS already includes the domain ("foo.local").
func qualifyHostName(host, domain string) string {
	host, domain = trimDot(host), trimDot(domain)
	if !strings.HasSuffix(host, "."+domain) {
		host += "." + domain
	}
	return host + "."
}

const (
	qClassCacheFlush uint16 = 1 << 15
)

// Server structure encapsulates both IPv4/IPv6 UDP connections
type Server struct {
	service  *ServiceEntry
	ipv4conn api.PacketConn
	ipv6conn api.PacketConn
	ipv4Mgr  *InterfaceManager
	ipv6Mgr  *InterfaceManager
	provider api.InterfaceProvider

	shouldShutdown chan struct{}
	shutdownLock   sync.Mutex
	refCount       sync.WaitGroup
	isShutdown     bool
	ttl            uint32
	ipFamily       IPType

	textMu sync.RWMutex // guards service.Text, which SetText replaces while recvLoop reads it
	nameMu sync.RWMutex // guards the instance name, which probe renames on conflict while recvLoop reads it

	probeName     atomic.Pointer[string] // name being probed, nil once the name is claimed
	probeConflict chan struct{}
	probeDefer    chan struct{} // RFC6762 8.2: lost the tie-break against a simultaneous probe

	recentMu sync.Mutex
	recent   map[recentRecord]time.Time // RFC6762 6: last multicast of a record per interface
}

type recentRecord struct {
	ifIndex int
	rr      string
}

// Constructs server structure
func newServer(ifaces []net.Interface, opts serverOpts) (*Server, error) {
	// Get interface provider (use default if not injected for testing)
	provider := opts.provider
	if provider == nil {
		provider = NewInterfaceProvider()
	}

	factory := opts.connFactory
	if factory == nil {
		factory = NewConnectionFactory()
	}

	// Determine mode
	var requested []string
	if len(ifaces) > 0 {
		requested = make([]string, len(ifaces))
		for i, iface := range ifaces {
			requested[i] = iface.Name
		}
	} else {
		ifaces = provider.MulticastInterfaces()
	}

	// Create SEPARATE managers for IPv4 and IPv6.
	ipv4Mgr := NewInterfaceManager(ifaces, requested)
	ipv6Mgr := NewInterfaceManager(ifaces, requested)

	var ipv4conn, ipv6conn api.PacketConn
	if opts.ipFamily&IPv4 != 0 {
		var err error
		if ipv4conn, err = factory.CreateIPv4Conn(ifaces); err != nil {
			log.Printf("[zeroconf] no suitable IPv4 interface: %s", err.Error())
			ipv4conn = nil
		}
	}
	if opts.ipFamily&IPv6 != 0 {
		var err error
		if ipv6conn, err = factory.CreateIPv6Conn(ifaces); err != nil {
			log.Printf("[zeroconf] no suitable IPv6 interface: %s", err.Error())
			ipv6conn = nil
		}
	}
	if ipv4conn == nil && ipv6conn == nil {
		// No supported interface left.
		return nil, fmt.Errorf("no supported interface")
	}

	s := &Server{
		ipv4conn:       ipv4conn,
		ipv6conn:       ipv6conn,
		ipv4Mgr:        ipv4Mgr,
		ipv6Mgr:        ipv6Mgr,
		provider:       provider,
		ttl:            opts.ttl,
		ipFamily:       opts.ipFamily,
		shouldShutdown: make(chan struct{}),
		probeConflict:  make(chan struct{}, 1),
		probeDefer:     make(chan struct{}, 1),
	}

	return s, nil
}

func (s *Server) start() {
	s.setProbeName()
	if s.ipv4conn != nil {
		s.refCount.Add(1)
		go s.recvLoop(s.ipv4conn)
	}
	if s.ipv6conn != nil {
		s.refCount.Add(1)
		go s.recvLoop(s.ipv6conn)
	}
	s.refCount.Add(1)
	go s.probe()

	// Start interface sync goroutine
	s.refCount.Add(1)
	go s.runInterfaceSync()
}

// SetText updates and announces the TXT records
func (s *Server) SetText(text []string) {
	s.textMu.Lock()
	s.service.Text = text
	s.textMu.Unlock()
	// while probing the name may still change; the announcement after probing carries the text
	s.nameMu.RLock()
	defer s.nameMu.RUnlock()
	if s.probeName.Load() == nil {
		s.announceText()
	}
}

func (s *Server) text() []string {
	s.textMu.RLock()
	defer s.textMu.RUnlock()
	// RFC 6763 6.1: an empty TXT record must contain a single zero-length string
	if len(s.service.Text) == 0 {
		return []string{""}
	}
	return s.service.Text
}

// Shutdown closes all udp connections and unregisters the service
func (s *Server) Shutdown() {
	s.shutdownLock.Lock()
	defer s.shutdownLock.Unlock()
	if s.isShutdown {
		return
	}

	// a name that is still being probed was never announced
	s.nameMu.RLock()
	if s.probeName.Load() == nil {
		if err := s.unregister(); err != nil {
			log.Printf("failed to unregister: %s", err)
		}
	}
	s.nameMu.RUnlock()

	close(s.shouldShutdown)

	if s.ipv4conn != nil {
		err := s.ipv4conn.Close()
		if err != nil {
			log.Printf("[zeroconf] unable to cleanly close server IPv4 connection: %s", err.Error())
		}
	}
	if s.ipv6conn != nil {
		err := s.ipv6conn.Close()
		if err != nil {
			log.Printf("[zeroconf] unable to cleanly close server IPv6 connection: %s", err.Error())
		}
	}

	// Wait for connection and routines to be closed
	s.refCount.Wait()
	s.isShutdown = true
}

// recvLoop is a long running routine to receive packets from a connection.
// It uses the PacketConn interface, allowing for mock injection in tests.
func (s *Server) recvLoop(c api.PacketConn) {
	defer s.refCount.Done()
	if c == nil {
		return
	}
	buf := make([]byte, 65536)
	for {
		select {
		case <-s.shouldShutdown:
			return
		default:
			n, ifIndex, from, err := c.ReadFrom(buf)
			if err != nil {
				// Backoff to prevent CPU spin on persistent errors
				select {
				case <-s.shouldShutdown:
					return
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			_ = s.parsePacket(buf[:n], ifIndex, from)
		}
	}
}

// parsePacket is used to parse an incoming packet
func (s *Server) parsePacket(packet []byte, ifIndex int, from net.Addr) error {
	var msg dns.Msg
	if err := msg.Unpack(packet); err != nil {
		// log.Printf("[ERR] zeroconf: Failed to unpack packet: %v", err)
		return err
	}
	return s.handleQuery(&msg, ifIndex, from)
}

// handleQuery is used to handle an incoming query
func (s *Server) handleQuery(query *dns.Msg, ifIndex int, from net.Addr) error {
	s.nameMu.RLock()
	defer s.nameMu.RUnlock()

	// RFC6762 6 and 11: only on-link responders sending from port 5353 can contest a name
	fromPeer := func() bool { return !isLegacyUnicast(from) && isOnLink(from, ifIndex) }

	// RFC6762 8.1 and 9: a response with different records for the name is a conflict, while probing or after
	name := s.probeName.Load()
	if query.Response && s.isConflict(query) && fromPeer() {
		signal(s.probeConflict)
		return nil
	}
	// RFC6762 6: questions in a response are ignored
	if query.Response {
		return nil
	}
	if name != nil && s.losesTieBreak(query.Ns, *name) && fromPeer() {
		signal(s.probeDefer)
	}

	// RFC6762 8.1: answer nothing while probing
	if name != nil {
		return nil
	}

	// Handle each question
	var err error
	// RFC6762 6: aggregate the multicast answers to all questions into one response
	multicast := newResponse(query)
	for i, q := range query.Question {
		if slices.Contains(query.Question[:i], q) {
			continue
		}
		resp := newResponse(query)
		if err = s.handleQuestion(q, &resp, query, ifIndex); err != nil {
			// log.Printf("[ERR] zeroconf: failed to handle question %v: %v", q, err)
			continue
		}
		// Check if there is an answer
		if len(resp.Answer) == 0 {
			continue
		}

		if isLegacyUnicast(from) {
			if !isOnLink(from, ifIndex) {
				continue
			}
			toLegacyUnicastResponse(&resp, q)
			if e := s.unicastResponse(&resp, ifIndex, from); e != nil {
				err = e
			}
		} else if isUnicastQuestion(q) {
			if !isOnLink(from, ifIndex) {
				continue
			}
			// Send unicast
			if e := s.unicastResponse(&resp, ifIndex, from); e != nil {
				err = e
			}
		} else {
			multicast.Answer = append(multicast.Answer, resp.Answer...)
			multicast.Extra = append(multicast.Extra, resp.Extra...)
		}
	}

	if len(multicast.Answer) == 0 {
		return err
	}

	// RFC6762 6: answers to probe queries may repeat after 250 ms and are not delayed
	if len(query.Ns) > 0 {
		if e := s.multicastQueryResponse(&multicast, ifIndex, 250*time.Millisecond); e != nil {
			err = e
		}
		return err
	}

	if !slices.ContainsFunc(multicast.Answer, isSharedRecord) {
		if e := s.multicastQueryResponse(&multicast, ifIndex, time.Second); e != nil {
			err = e
		}
		return err
	}

	// RFC6762 6: delay responses with shared records by 20-120 ms
	instance := s.service.ServiceInstanceName()
	s.refCount.Add(1)
	go func() {
		defer s.refCount.Done()
		select {
		case <-time.After(sharedResponseDelay()):
			// Shutdown holds the lock from the goodbye on, so nothing is sent after it
			if s.shutdownLock.TryLock() {
				// a rename on conflict makes the answer stale
				s.nameMu.RLock()
				if s.probeName.Load() == nil && s.service.ServiceInstanceName() == instance {
					_ = s.multicastQueryResponse(&multicast, ifIndex, time.Second)
				}
				s.nameMu.RUnlock()
				s.shutdownLock.Unlock()
			}
		case <-s.shouldShutdown:
		}
	}()

	return err
}

func sharedResponseDelay() time.Duration {
	return 20*time.Millisecond + time.Duration(rand.Int63n(int64(100*time.Millisecond)))
}

// isSharedRecord reports whether rr is shared; all other records this server answers with are unique.
func isSharedRecord(rr dns.RR) bool {
	return rr.Header().Rrtype == dns.TypePTR
}

// multicastQueryResponse multicasts resp without the answers multicast on ifIndex within window (RFC6762 6).
func (s *Server) multicastQueryResponse(resp *dns.Msg, ifIndex int, window time.Duration) error {
	now := time.Now()
	var answers []dns.RR

	s.recentMu.Lock()
	if s.recent == nil {
		s.recent = make(map[recentRecord]time.Time)
	}
	for k, t := range s.recent {
		if now.Sub(t) >= time.Second {
			delete(s.recent, k)
		}
	}
	for _, rr := range resp.Answer {
		k := recentRecord{ifIndex, recordKey(rr)}
		if t, ok := s.recent[k]; !ok || now.Sub(t) >= window {
			s.recent[k] = now
			answers = append(answers, rr)
		}
	}
	s.recentMu.Unlock()

	if len(answers) == 0 {
		return nil
	}
	resp.Answer = answers
	return s.multicastResponse(resp, ifIndex)
}

// recordKey identifies rr independent of its TTL and cache-flush bit.
func recordKey(rr dns.RR) string {
	rr = dns.Copy(rr)
	rr.Header().Ttl = 0
	rr.Header().Class &^= qClassCacheFlush
	return rr.String()
}

func newResponse(query *dns.Msg) dns.Msg {
	resp := dns.Msg{}
	resp.SetReply(query)
	resp.Compress = true
	resp.RecursionDesired = false
	resp.Authoritative = true
	resp.Question = nil // RFC6762 section 6 "responses MUST NOT contain any questions"
	resp.Answer = []dns.RR{}
	resp.Extra = []dns.RR{}
	return resp
}

// RFC6762 7.1. Known-Answer Suppression
func isKnownAnswer(resp *dns.Msg, query *dns.Msg) bool {
	if len(resp.Answer) == 0 || len(query.Answer) == 0 {
		return false
	}

	if resp.Answer[0].Header().Rrtype != dns.TypePTR {
		return false
	}
	answer := resp.Answer[0].(*dns.PTR)

	for _, known := range query.Answer {
		hdr := known.Header()
		if hdr.Rrtype != answer.Hdr.Rrtype {
			continue
		}
		ptr := known.(*dns.PTR)
		if ptr.Ptr == answer.Ptr && hdr.Ttl >= answer.Hdr.Ttl/2 {
			// log.Printf("skipping known answer: %v", ptr)
			return true
		}
	}

	return false
}

// handleQuestion is used to handle an incoming question
func (s *Server) handleQuestion(q dns.Question, resp *dns.Msg, query *dns.Msg, ifIndex int) error {
	if s.service == nil {
		return nil
	}

	switch q.Name {
	case s.service.ServiceTypeName():
		s.serviceTypeName(resp, s.ttl)
		if isKnownAnswer(resp, query) {
			resp.Answer = nil
		}

	case s.service.ServiceName():
		s.composeBrowsingAnswers(resp, ifIndex)
		if isKnownAnswer(resp, query) {
			resp.Answer = nil
		}

	case s.service.ServiceInstanceName():
		s.composeLookupAnswers(resp, s.ttl, ifIndex, false)

	case s.service.HostName:
		// RFC 6762 6.2: the other address type goes into the additional section
		for _, rr := range s.appendAddrs(nil, s.ttl, ifIndex, false) {
			if q.Qtype == dns.TypeANY || q.Qtype == rr.Header().Rrtype {
				resp.Answer = append(resp.Answer, rr)
			} else if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
				resp.Extra = append(resp.Extra, rr)
			}
		}
	default:
		// handle matching subtype query
		for _, subtype := range s.service.Subtypes {
			if q.Name == subtype {
				s.composeBrowsingAnswers(resp, ifIndex)
				// RFC 6763 7.1: the PTR answering a subtype query carries the subtype name
				resp.Answer[len(resp.Answer)-1].Header().Name = subtype
				if isKnownAnswer(resp, query) {
					resp.Answer = nil
				}
				break
			}
		}
	}

	return nil
}

func (s *Server) composeBrowsingAnswers(resp *dns.Msg, ifIndex int) {
	ptr := &dns.PTR{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceName(),
			Rrtype: dns.TypePTR,
			Class:  dns.ClassINET,
			Ttl:    s.ttl,
		},
		Ptr: s.service.ServiceInstanceName(),
	}
	resp.Answer = append(resp.Answer, ptr)

	txt := &dns.TXT{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeTXT,
			Class:  dns.ClassINET,
			Ttl:    s.ttl,
		},
		Txt: s.text(),
	}
	srv := &dns.SRV{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeSRV,
			Class:  dns.ClassINET,
			Ttl:    s.ttl,
		},
		Priority: 0,
		Weight:   0,
		Port:     uint16(s.service.Port),
		Target:   s.service.HostName,
	}
	resp.Extra = append(resp.Extra, srv, txt)

	resp.Extra = s.appendAddrs(resp.Extra, s.ttl, ifIndex, false)
}

func (s *Server) composeLookupAnswers(resp *dns.Msg, ttl uint32, ifIndex int, flushCache bool) {
	// From RFC6762
	//    The most significant bit of the rrclass for a record in the Answer
	//    Section of a response message is the Multicast DNS cache-flush bit
	//    and is discussed in more detail below in Section 10.2, "Announcements
	//    to Flush Outdated Cache Entries".
	ptr := &dns.PTR{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceName(),
			Rrtype: dns.TypePTR,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		},
		Ptr: s.service.ServiceInstanceName(),
	}
	srv := &dns.SRV{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeSRV,
			Class:  dns.ClassINET | qClassCacheFlush,
			Ttl:    ttl,
		},
		Priority: 0,
		Weight:   0,
		Port:     uint16(s.service.Port),
		Target:   s.service.HostName,
	}
	txt := &dns.TXT{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeTXT,
			Class:  dns.ClassINET | qClassCacheFlush,
			Ttl:    ttl,
		},
		Txt: s.text(),
	}
	dnssd := &dns.PTR{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceTypeName(),
			Rrtype: dns.TypePTR,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		},
		Ptr: s.service.ServiceName(),
	}
	resp.Answer = append(resp.Answer, srv, txt, ptr, dnssd)

	for _, subtype := range s.service.Subtypes {
		resp.Answer = append(resp.Answer,
			&dns.PTR{
				Hdr: dns.RR_Header{
					Name:   subtype,
					Rrtype: dns.TypePTR,
					Class:  dns.ClassINET,
					Ttl:    ttl,
				},
				Ptr: s.service.ServiceInstanceName(),
			})
	}

	resp.Answer = s.appendAddrs(resp.Answer, ttl, ifIndex, flushCache)
}

func (s *Server) serviceTypeName(resp *dns.Msg, ttl uint32) {
	// From RFC6762
	// 9.  Service Type Enumeration
	//
	//    For this purpose, a special meta-query is defined.  A DNS query for
	//    PTR records with the name "_services._dns-sd._udp.<Domain>" yields a
	//    set of PTR records, where the rdata of each PTR record is the two-
	//    label <Service> name, plus the same domain, e.g.,
	//    "_http._tcp.<Domain>".
	dnssd := &dns.PTR{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceTypeName(),
			Rrtype: dns.TypePTR,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		},
		Ptr: s.service.ServiceName(),
	}
	resp.Answer = append(resp.Answer, dnssd)
}

// Perform probing & announcement
func (s *Server) probe() {
	defer s.refCount.Done()

	// Wait for a random duration uniformly distributed between 0 and 250 ms
	// before sending the first probe packet.
	timer := time.NewTimer(time.Duration(rand.Intn(250)) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.shouldShutdown:
		return
	}

	// RFC6762 9 and RFC6763 appendix D: on conflict rename to "Name (2)", "Name (3)", ... and probe again
	base := s.service.Instance
	for n := 2; ; n++ {
		conflict, ok := s.sendProbes(timer)
		if !ok {
			return
		}
		if !conflict {
			s.probeName.Store(nil)
			// RFC6762 9: keep defending the claimed name, a later conflict renames as well
			if !s.announce(timer) {
				return
			}
		}

		name := fmt.Sprintf("%s (%d)", base, n)
		log.Printf("[INFO] zeroconf: name %q already in use, renaming to %q", s.service.Instance, name)
		s.nameMu.Lock()
		s.service.setInstance(name)
		s.setProbeName()
		s.nameMu.Unlock()

		// RFC6762 8.1: after 15 conflicts wait at least five seconds before each further probe
		if conflicts := n - 1; conflicts >= 15 {
			timer.Reset(5 * time.Second)
			select {
			case <-timer.C:
			case <-s.shouldShutdown:
				return
			}
		}
	}
}

// announce sends the announcements and then waits for a conflict. It reports
// whether another host claimed the name, and false if the server shut down.
func (s *Server) announce(timer *time.Timer) bool {
	// From RFC6762
	//    The Multicast DNS responder MUST send at least two unsolicited
	//    responses, one second apart. To provide increased robustness against
	//    packet loss, a responder MAY send up to eight unsolicited responses,
	//    provided that the interval between unsolicited responses increases by
	//    at least a factor of two with every response sent.
	timeout := time.Second
	for i := 0; i < multicastRepetitions; i++ {
		// Use active interfaces from both managers
		ipv4ActiveIfaces := s.ipv4Mgr.GetActiveInterfaces()
		ipv6ActiveIfaces := s.ipv6Mgr.GetActiveInterfaces()

		activeIfaces := mergeInterfaces(ipv4ActiveIfaces, ipv6ActiveIfaces)
		for _, intf := range activeIfaces {
			resp := new(dns.Msg)
			resp.Response = true
			// TODO: make response authoritative if we are the publisher
			resp.Compress = true
			resp.Answer = []dns.RR{}
			resp.Extra = []dns.RR{}
			s.composeLookupAnswers(resp, s.ttl, intf.Index, true)
			if err := s.multicastResponse(resp, intf.Index); err != nil {
				log.Println("[ERR] zeroconf: failed to send announcement:", err.Error())
			}
		}
		timer.Reset(timeout)
		select {
		case <-timer.C:
		case <-s.probeConflict:
			return true
		case <-s.shouldShutdown:
			return false
		}
		timeout *= 2
	}

	select {
	case <-s.probeConflict:
		return true
	case <-s.shouldShutdown:
		return false
	}
}

// sendProbes sends three probes for the instance name 250 ms apart. It reports
// whether another host answered for the name, and false if the server shut down.
func (s *Server) sendProbes(timer *time.Timer) (bool, bool) {
	// discard a conflict reported for the previous name
	drain(s.probeConflict)
	drain(s.probeDefer)

	// RFC6762 8.1: probes ask for ANY and carry the proposed records in the authority section
	q := new(dns.Msg)
	q.SetQuestion(s.service.ServiceInstanceName(), dns.TypeANY)
	q.RecursionDesired = false

	q.Ns = s.probeRecords()

	var deferrals int
	for i := 0; i < 3; i++ {
		if err := s.multicastResponse(q, 0); err != nil {
			log.Println("[ERR] zeroconf: failed to send probe:", err.Error())
		}
		timer.Reset(250 * time.Millisecond)
		select {
		case <-timer.C:
		case <-s.shouldShutdown:
			return false, false
		}
		select {
		case <-s.probeConflict:
			return true, true
		case <-s.probeDefer:
			// a host that keeps winning the tie-break holds the name, rename instead of deferring forever
			if deferrals++; deferrals >= maxProbeDeferrals {
				return true, true
			}
			// RFC6762 8.2: defer to the winner, wait one second and probe again
			timer.Reset(time.Second)
			select {
			case <-timer.C:
			case <-s.shouldShutdown:
				return false, false
			}
			drain(s.probeDefer)
			i = -1
		default:
		}
	}
	return false, true
}

// probeRecords returns the proposed records of the instance name.
func (s *Server) probeRecords() []dns.RR {
	srv := &dns.SRV{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeSRV,
			Class:  dns.ClassINET,
			Ttl:    s.ttl,
		},
		Priority: 0,
		Weight:   0,
		Port:     uint16(s.service.Port),
		Target:   s.service.HostName,
	}
	txt := &dns.TXT{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeTXT,
			Class:  dns.ClassINET,
			Ttl:    s.ttl,
		},
		Txt: s.text(),
	}
	return []dns.RR{srv, txt}
}

// losesTieBreak reports whether the authority records of a simultaneous probe for
// name are lexicographically later than the proposed records (RFC6762 8.2).
func (s *Server) losesTieBreak(ns []dns.RR, name string) bool {
	var theirs []dns.RR
	for _, rr := range ns {
		if strings.EqualFold(rr.Header().Name, name) {
			theirs = append(theirs, rr)
		}
	}
	if len(theirs) == 0 {
		return false
	}
	ours := s.probeRecords()
	slices.SortFunc(ours, compareRecords)
	slices.SortFunc(theirs, compareRecords)
	return slices.CompareFunc(ours, theirs, compareRecords) < 0
}

// isConflict reports whether a response carries a unique record of the claimed
// instance name with different data (RFC6762 9).
func (s *Server) isConflict(resp *dns.Msg) bool {
	name := canonicalName(s.service.ServiceInstanceName())
	ours := s.probeRecords()
	for _, rr := range slices.Concat(resp.Answer, resp.Extra) {
		// goodbye records release a name rather than claim it
		if hdr := rr.Header(); hdr.Ttl == 0 || !strings.EqualFold(hdr.Name, name) {
			continue
		}
		for _, our := range ours {
			if our.Header().Rrtype == rr.Header().Rrtype && compareRecords(our, rr) != 0 {
				return true
			}
		}
	}
	return false
}

// compareRecords orders records by class, type and raw rdata (RFC6762 8.2).
func compareRecords(a, b dns.RR) int {
	ha, hb := a.Header(), b.Header()
	if c := cmp.Compare(ha.Class&^qClassCacheFlush, hb.Class&^qClassCacheFlush); c != 0 {
		return c
	}
	if c := cmp.Compare(ha.Rrtype, hb.Rrtype); c != 0 {
		return c
	}
	return bytes.Compare(rdata(a), rdata(b))
}

// rdata returns the uncompressed wire format of the record data.
func rdata(rr dns.RR) []byte {
	buf := make([]byte, dns.Len(rr))
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	return buf[off-int(rr.Header().Rdlength) : off]
}

// signal notifies ch without blocking.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// drain discards a pending notification of ch.
func drain(ch chan struct{}) {
	select {
	case <-ch:
	default:
	}
}

// setProbeName marks the current instance name as being probed.
func (s *Server) setProbeName() {
	name := canonicalName(s.service.ServiceInstanceName())
	s.probeName.Store(&name)
}

// canonicalName returns name in the escaped presentation format of received messages.
func canonicalName(name string) string {
	buf := make([]byte, 256)
	off, err := dns.PackDomainName(name, buf, 0, nil, false)
	if err != nil {
		return name
	}
	res, _, err := dns.UnpackDomainName(buf[:off], 0)
	if err != nil {
		return name
	}
	return res
}

// announceText sends a Text announcement with cache flush enabled
func (s *Server) announceText() {
	resp := new(dns.Msg)
	resp.Response = true

	txt := &dns.TXT{
		Hdr: dns.RR_Header{
			Name:   s.service.ServiceInstanceName(),
			Rrtype: dns.TypeTXT,
			Class:  dns.ClassINET | qClassCacheFlush,
			Ttl:    s.ttl,
		},
		Txt: s.text(),
	}

	resp.Answer = []dns.RR{txt}
	_ = s.multicastResponse(resp, 0)
}

func (s *Server) unregister() error {
	resp := new(dns.Msg)
	resp.Response = true
	resp.Answer = []dns.RR{}
	resp.Extra = []dns.RR{}
	s.composeLookupAnswers(resp, 0, 0, true)
	return s.multicastResponse(resp, 0)
}

func (s *Server) appendAddrs(list []dns.RR, ttl uint32, ifIndex int, flushCache bool) []dns.RR {
	v4 := s.service.AddrIPv4
	v6 := s.service.AddrIPv6
	if len(v4) == 0 && len(v6) == 0 {
		iface, _ := net.InterfaceByIndex(ifIndex)
		if iface != nil {
			a4, a6 := s.ipFamily.filter(addrsForInterface(iface))
			v4 = append(v4, a4...)
			v6 = append(v6, a6...)
		}
	}
	if ttl > 0 {
		// RFC6762 Section 10 says A/AAAA records SHOULD
		// use TTL of 120s, to account for network interface
		// and IP address changes.
		ttl = 120
	}
	var cacheFlushBit uint16
	if flushCache {
		cacheFlushBit = qClassCacheFlush
	}
	for _, ipv4 := range v4 {
		a := &dns.A{
			Hdr: dns.RR_Header{
				Name:   s.service.HostName,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET | cacheFlushBit,
				Ttl:    ttl,
			},
			A: ipv4,
		}
		list = append(list, a)
	}
	for _, ipv6 := range v6 {
		aaaa := &dns.AAAA{
			Hdr: dns.RR_Header{
				Name:   s.service.HostName,
				Rrtype: dns.TypeAAAA,
				Class:  dns.ClassINET | cacheFlushBit,
				Ttl:    ttl,
			},
			AAAA: ipv6,
		}
		list = append(list, aaaa)
	}
	return list
}

// filter drops the addresses of the families t does not select.
func (t IPType) filter(v4, v6 []net.IP) ([]net.IP, []net.IP) {
	if t&IPv4 == 0 {
		v4 = nil
	}
	if t&IPv6 == 0 {
		v6 = nil
	}
	return v4, v6
}

func addrsForInterface(iface *net.Interface) ([]net.IP, []net.IP) {
	var v4, v6, v6local []net.IP
	addrs, _ := iface.Addrs()
	for _, address := range addrs {
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				v4 = append(v4, ipnet.IP)
			} else {
				switch ip := ipnet.IP.To16(); ip != nil {
				case ip.IsGlobalUnicast():
					v6 = append(v6, ipnet.IP)
				case ip.IsLinkLocalUnicast():
					v6local = append(v6local, ipnet.IP)
				}
			}
		}
	}
	if len(v6) == 0 {
		v6 = v6local
	}
	return v4, v6
}

// unicastResponse is used to send a unicast response packet
func (s *Server) unicastResponse(resp *dns.Msg, ifIndex int, from net.Addr) error {
	buf, err := resp.Pack()
	if err != nil {
		return err
	}
	addr := from.(*net.UDPAddr)
	if addr.IP.To4() != nil {
		_, err = s.ipv4conn.WriteTo(buf, ifIndex, addr)
		return err
	}
	_, err = s.ipv6conn.WriteTo(buf, ifIndex, addr)
	return err
}

// multicastResponse is used to send a multicast response packet
func (s *Server) multicastResponse(msg *dns.Msg, ifIndex int) error {
	buf, err := msg.Pack()
	if err != nil {
		return fmt.Errorf("failed to pack msg %v: %w", msg, err)
	}

	// Send to IPv4 multicast group
	if s.ipv4conn != nil {
		var indices []int
		if ifIndex != 0 {
			indices = []int{ifIndex}
		} else {
			indices = s.ipv4Mgr.ActiveIndices()
		}
		for _, idx := range indices {
			if _, err := s.ipv4conn.WriteTo(buf, idx, ipv4Addr); err != nil {
				s.ipv4Mgr.MarkFailed(idx, err)
			} else {
				s.ipv4Mgr.MarkSent(idx)
			}
		}
	}

	// Send to IPv6 multicast group
	if s.ipv6conn != nil {
		var indices []int
		if ifIndex != 0 {
			indices = []int{ifIndex}
		} else {
			indices = s.ipv6Mgr.ActiveIndices()
		}
		for _, idx := range indices {
			if _, err := s.ipv6conn.WriteTo(buf, idx, ipv6Addr); err != nil {
				s.ipv6Mgr.MarkFailed(idx, err)
			} else {
				s.ipv6Mgr.MarkSent(idx)
			}
		}
	}

	return nil
}

// RFC6762 6.7: a query from a source port other than 5353 comes from a legacy resolver.
func isLegacyUnicast(from net.Addr) bool {
	addr, ok := from.(*net.UDPAddr)
	return ok && addr.Port != ipv4Addr.Port
}

// isOnLink reports whether from is an IPv6 link-local address or lies in a subnet of
// interface ifIndex. RFC6762 11 requires dropping unicast-answered queries from elsewhere.
func isOnLink(from net.Addr, ifIndex int) bool {
	addr, ok := from.(*net.UDPAddr)
	if !ok {
		return false
	}
	if addr.IP.To4() == nil && addr.IP.IsLinkLocalUnicast() {
		return true
	}
	iface, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	return inSubnet(addr.IP, addrs)
}

func inSubnet(ip net.IP, addrs []net.Addr) bool {
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

// toLegacyUnicastResponse turns resp into a conventional unicast DNS response (RFC6762 6.7):
// it repeats the question, clears the cache-flush bit and caps TTLs at 10 seconds.
func toLegacyUnicastResponse(resp *dns.Msg, q dns.Question) {
	resp.Question = []dns.Question{q}
	for _, rr := range append(resp.Answer, resp.Extra...) {
		hdr := rr.Header()
		hdr.Class &^= qClassCacheFlush
		hdr.Ttl = min(hdr.Ttl, 10)
	}
}

func isUnicastQuestion(q dns.Question) bool {
	// From RFC6762
	// 18.12.  Repurposing of Top Bit of qclass in Question Section
	//
	//    In the Question Section of a Multicast DNS query, the top bit of the
	//    qclass field is used to indicate that unicast responses are preferred
	//    for this particular question.  (See Section 5.4.)
	return q.Qclass&qClassCacheFlush != 0
}

// runInterfaceSync periodically syncs the interface managers with the current
// system interface state, detecting recovered interfaces.
func (s *Server) runInterfaceSync() {
	defer s.refCount.Done()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.shouldShutdown:
			return
		case <-ticker.C:
			s.syncInterfaces()
		}
	}
}

// syncInterfaces updates both interface managers with current system state.
func (s *Server) syncInterfaces() {
	current := s.provider.MulticastInterfaces()

	// Helper to sync a single manager
	syncManager := func(mgr *InterfaceManager, conn api.PacketConn, groupIP net.IP) {
		if conn == nil || mgr == nil {
			return
		}
		for _, iface := range mgr.Sync(current) {
			if err := conn.JoinGroup(&iface, &net.UDPAddr{IP: groupIP}); err != nil {
				mgr.SetBackoff(iface.Name)
			} else {
				mgr.Activate(iface)
			}
		}
	}

	syncManager(s.ipv4Mgr, s.ipv4conn, mdnsGroupIPv4)
	syncManager(s.ipv6Mgr, s.ipv6conn, mdnsGroupIPv6)
}

func mergeInterfaces(ipv4Ifaces, ipv6Ifaces []net.Interface) []net.Interface {
	ifacesMap := make(map[string]net.Interface)
	// add all IPv4 interfaces
	for _, intf := range ipv4Ifaces {
		ifacesMap[intf.Name] = intf
	}

	// check for IPv6 interfaces that are not supporting IPv4 and adding them
	for _, intf := range ipv6Ifaces {
		if _, exists := ifacesMap[intf.Name]; !exists {
			ifacesMap[intf.Name] = intf
		}
	}

	// merge interfaces
	merged := make([]net.Interface, 0, len(ifacesMap))
	for _, intf := range ifacesMap {
		merged = append(merged, intf)
	}
	return merged
}
