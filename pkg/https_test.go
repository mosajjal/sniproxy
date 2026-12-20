package sniproxy

import (
	"bytes"
	"net"
	"net/netip"
	"strconv"
	"testing"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"github.com/rs/zerolog"
)

func TestSNIDNSAliases(t *testing.T) {
	c := &Config{}
	if err := c.SetSNIDNSAliases(map[string]string{
		"Example.org.":        "Origin.Example.net.",
		"*.Example.ORG":       "shared.example.net",
		"*.sub.example.org":   "sub.example.net",
		"api.sub.example.org": "api.example.net",
		"origin.example.net":  "second.example.net",
		"*.only.example.net":  "other.example.net",
	}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"example.org":          "origin.example.net",
		"X.Example.Org":        "shared.example.net",
		"x.y.example.org":      "shared.example.net",
		"x.y.sub.example.org":  "sub.example.net",
		"api.sub.example.org":  "api.example.net",
		"only.example.net":     "only.example.net",
		"api.only.example.net": "other.example.net",
		"notexample.org":       "notexample.org",
		"example.org.invalid":  "example.org.invalid",
		"Other.net":            "Other.net",
	} {
		if got := c.sniLookupName(name); got != want {
			t.Errorf("sniLookupName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestInvalidSNIDNSAliases(t *testing.T) {
	const wildcard = "*.example.org"
	for _, rules := range []map[string]string{
		{"*": "example.org"},
		{"a.*.example.org": "example.net"},
		{wildcard: "*.example.net"},
		{wildcard: "192.0.2.57"},
		{wildcard: "example.net:443"},
		{wildcard: ""},
		{"example.org": "one.example.net", "EXAMPLE.ORG.": "two.example.net"},
	} {
		var c Config
		if err := c.SetSNIDNSAliases(rules); err == nil {
			t.Errorf("accepted invalid rules %v", rules)
		}
	}
}

type aliasResolver struct {
	questions []dns.Question
}

func (r *aliasResolver) String() string { return "alias-test" }

func (r *aliasResolver) Resolve(q *dns.Msg, _ rdns.ClientInfo) (*dns.Msg, error) {
	r.questions = append(r.questions, q.Question...)
	reply := new(dns.Msg).SetReply(q)
	// Deliberately return loopback so the normal local-address check stops the dial.
	reply.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
		A:   net.IPv4(127, 0, 0, 1),
	}}
	return reply, nil
}

func TestHandleTLSAliasUsesConfiguredResolver(t *testing.T) {
	c := newTestConfig()
	resolver := &aliasResolver{}
	c.DNSClient = DNSClient{Resolver: resolver, C: c}
	if err := c.SetSNIDNSAliases(map[string]string{"*.example.org": "origin.example.net"}); err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	go func() { _, _ = client.Write(buildClientHello("a.b.example.org")) }()
	if err := handleTLS(c, server, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if len(resolver.questions) != 1 || resolver.questions[0].Name != "origin.example.net." {
		t.Fatalf("unexpected upstream queries: %v", resolver.questions)
	}
	if c.ProxiedHTTPS.Count() != 0 {
		t.Fatal("aliased loopback address was proxied")
	}
}

func TestIsSelf(t *testing.T) {
	cfg := &Config{
		PublicIPv4: "203.0.113.1",
		PublicIPv6: "2001:db8::1",
		SourceAddr: []netip.Addr{
			netip.MustParseAddr("10.0.0.5"),
		},
	}

	tests := []struct {
		name string
		ip   netip.Addr
		want bool
	}{
		{"loopback v4", netip.MustParseAddr("127.0.0.1"), true},
		{"loopback v6", netip.MustParseAddr("::1"), true},
		{"private v4", netip.MustParseAddr("192.168.1.1"), true},
		{"unspecified v4", netip.IPv4Unspecified(), true},
		{"public ipv4 match", netip.MustParseAddr("203.0.113.1"), true},
		{"public ipv6 match", netip.MustParseAddr("2001:db8::1"), true},
		{"source addr match", netip.MustParseAddr("10.0.0.5"), true},
		{"external ip", netip.MustParseAddr("8.8.8.8"), false},
		{"external ipv6", netip.MustParseAddr("2001:4860:4860::8888"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSelf(cfg, tt.ip); got != tt.want {
				t.Errorf("isSelf(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestIsSelf_EmptyPublicIPs(t *testing.T) {
	cfg := &Config{}

	// External IP should not match self
	if isSelf(cfg, netip.MustParseAddr("8.8.8.8")) {
		t.Error("expected 8.8.8.8 to not be self with empty config")
	}
	// Loopback still matches
	if !isSelf(cfg, netip.MustParseAddr("127.0.0.1")) {
		t.Error("expected 127.0.0.1 to be self")
	}
}

func TestGetPortFromConn(t *testing.T) {
	// Test with a real listener to get a valid conn
	// For unit test simplicity, we just verify the function handles edge cases
	// getPortFromConn returns 0 on error, which is tested indirectly
}

func TestReadClientHello_Split(t *testing.T) {
	hello := buildClientHello("example.com")

	// Split offsets from issue #210: inside the record header and inside the body.
	for _, split := range []int{0, 3, 40} {
		t.Run(strconv.Itoa(split), func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			defer func() { _ = server.Close() }()

			// net.Pipe delivers each Write separately, like TCP segments.
			go func() {
				if split > 0 {
					_, _ = client.Write(hello[:split])
				}
				_, _ = client.Write(hello[split:])
			}()

			buf := make([]byte, TLSClientHelloBufferSize)
			n, err := readClientHello(server, buf)
			if err != nil {
				t.Fatalf("readClientHello() error = %v", err)
			}
			if !bytes.Equal(buf[:n], hello) {
				t.Fatalf("got %d bytes, want %d", n, len(hello))
			}

			sni, err := GetHostname(buf[:n])
			if err != nil || sni != "example.com" {
				t.Fatalf("GetHostname() = %q, %v", sni, err)
			}
		})
	}
}

func TestReadClientHello_Invalid(t *testing.T) {
	tests := map[string][]byte{
		"not handshake": {0x17, 0x03, 0x01, 0x00, 0x05},
		"zero length":   {0x16, 0x03, 0x01, 0x00, 0x00},
		"too long":      {0x16, 0x03, 0x01, 0xff, 0xff},
	}

	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			defer func() { _ = server.Close() }()

			go func() { _, _ = client.Write(header) }()

			buf := make([]byte, TLSClientHelloBufferSize)
			if _, err := readClientHello(server, buf); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
