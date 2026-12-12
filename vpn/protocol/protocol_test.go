package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"testing"
)

type wireFixtures struct {
	Controls []struct {
		Name     string
		Kind     string
		Object   json.RawMessage
		FrameHex string `json:"frame_hex"`
	}
	Varints   []struct{ Value, Hex string }
	Datagrams []struct {
		Name       string
		ContextID  uint64 `json:"context_id"`
		PayloadHex string `json:"payload_hex"`
		Hex        string
	}
	Capsules []struct {
		Name       string
		Type       uint64
		PayloadHex string `json:"payload_hex"`
		Hex        string
	}
	Addresses []struct {
		Name  string
		Items []struct {
			RequestID uint64 `json:"request_id"`
			Prefix    string
		}
		PayloadHex string `json:"payload_hex"`
	}
	Routes []struct {
		Name  string
		Items []struct {
			StartIP    string `json:"start_ip"`
			EndIP      string `json:"end_ip"`
			IPProtocol uint8  `json:"ip_protocol"`
		}
		PayloadHex string `json:"payload_hex"`
	}
	IPPackets []struct {
		Name    string
		Hex     string
		Version uint8
		SrcIP   string `json:"src_ip"`
		DstIP   string `json:"dst_ip"`
		Network string
		SrcPort uint16 `json:"src_port"`
		DstPort uint16 `json:"dst_port"`
	} `json:"ip_packets"`
	Invalid    []struct{ Name, Kind, Hex string }
	ICMPErrors []struct {
		Name              string
		Hex               string
		MappedHex         string `json:"mapped_hex"`
		RewriteDst        string `json:"rewrite_dst"`
		QuotedSrc         string `json:"quoted_src"`
		QuotedDst         string `json:"quoted_dst"`
		Network           string
		SrcPort           uint16 `json:"src_port"`
		DstPort           uint16 `json:"dst_port"`
		QuotedTotalLength int    `json:"quoted_total_length"`
		QuoteLength       int    `json:"quote_length"`
	} `json:"icmp_errors"`
}

func loadFixtures(t *testing.T) wireFixtures {
	t.Helper()
	data, err := os.ReadFile("../testdata/wire.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures wireFixtures
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func unhex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCrossLanguageWireFixtures(t *testing.T) {
	fixtures := loadFixtures(t)
	for _, item := range fixtures.Controls {
		t.Run(item.Name, func(t *testing.T) {
			var value any
			if item.Kind == "open" {
				value = &Open{}
			} else {
				value = &Reply{}
			}
			frame := unhex(t, item.FrameHex)
			reader := bytes.NewReader(append(append([]byte(nil), frame...), []byte("TCP-BYTES")...))
			if err := ReadControl(reader, value); err != nil {
				t.Fatal(err)
			}
			remaining, _ := io.ReadAll(reader)
			if string(remaining) != "TCP-BYTES" {
				t.Fatalf("control decoder consumed following stream data: %q", remaining)
			}
			var encoded bytes.Buffer
			if err := WriteControl(&encoded, value); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encoded.Bytes(), frame) {
				t.Fatalf("wire mismatch:\n%x\n%x", encoded.Bytes(), frame)
			}
		})
	}
	for _, item := range fixtures.Varints {
		value, _ := strconv.ParseUint(item.Value, 10, 64)
		encoded, err := AppendVarint(nil, value)
		if err != nil || !bytes.Equal(encoded, unhex(t, item.Hex)) {
			t.Fatalf("varint %s: %x %v", item.Value, encoded, err)
		}
		got, consumed, err := ConsumeVarint(encoded)
		if err != nil || got != value || consumed != len(encoded) {
			t.Fatalf("decode varint %s: %d/%d %v", item.Value, got, consumed, err)
		}
	}
	for _, item := range fixtures.Datagrams {
		encoded, err := EncodeDatagram(item.ContextID, unhex(t, item.PayloadHex))
		if err != nil || !bytes.Equal(encoded, unhex(t, item.Hex)) {
			t.Fatalf("datagram %s: %x %v", item.Name, encoded, err)
		}
		id, payload, err := DecodeDatagram(encoded)
		if err != nil || id != item.ContextID || !bytes.Equal(payload, unhex(t, item.PayloadHex)) {
			t.Fatalf("decode datagram %s: %d %x %v", item.Name, id, payload, err)
		}
	}
	for _, item := range fixtures.Capsules {
		var encoded bytes.Buffer
		if err := WriteCapsule(&encoded, item.Type, unhex(t, item.PayloadHex)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(encoded.Bytes(), unhex(t, item.Hex)) {
			t.Fatalf("capsule fixture mismatch %s", item.Name)
		}
		capsule, err := ReadCapsule(bytes.NewReader(encoded.Bytes()))
		if err != nil || capsule.Type != item.Type || !bytes.Equal(capsule.Data, unhex(t, item.PayloadHex)) {
			t.Fatalf("decode capsule %s: %+v %v", item.Name, capsule, err)
		}
	}
	for _, item := range fixtures.Addresses {
		var addresses []Address
		for _, a := range item.Items {
			addresses = append(addresses, Address{RequestID: a.RequestID, Prefix: netip.MustParsePrefix(a.Prefix)})
		}
		encoded, err := EncodeAddresses(addresses)
		if err != nil || !bytes.Equal(encoded, unhex(t, item.PayloadHex)) {
			t.Fatalf("address fixture %s: %x %v", item.Name, encoded, err)
		}
		decoded, err := DecodeAddresses(encoded)
		if err != nil || !reflect.DeepEqual(addresses, decoded) {
			t.Fatalf("address decode: %+v %v", decoded, err)
		}
	}
	for _, item := range fixtures.Routes {
		var routes []Route
		for _, route := range item.Items {
			routes = append(routes, Route{StartIP: netip.MustParseAddr(route.StartIP), EndIP: netip.MustParseAddr(route.EndIP), IPProtocol: route.IPProtocol})
		}
		encoded, err := EncodeRoutes(routes)
		if err != nil || !bytes.Equal(encoded, unhex(t, item.PayloadHex)) {
			t.Fatalf("route fixture %s: %x %v", item.Name, encoded, err)
		}
		decoded, err := DecodeRoutes(encoded)
		if err != nil || !reflect.DeepEqual(routes, decoded) {
			t.Fatalf("route decode: %+v %v", decoded, err)
		}
	}
	for _, item := range fixtures.IPPackets {
		packet, err := ParseIPPacket(unhex(t, item.Hex))
		if err != nil || packet.Version != item.Version || packet.SrcIP.String() != item.SrcIP || packet.DstIP.String() != item.DstIP || packet.Network != item.Network || packet.SrcPort != item.SrcPort || packet.DstPort != item.DstPort {
			t.Fatalf("IP fixture %s: %+v %v", item.Name, packet, err)
		}
	}
	for _, item := range fixtures.Invalid {
		var err error
		data := unhex(t, item.Hex)
		switch item.Kind {
		case "varint":
			_, _, err = ConsumeVarint(data)
		case "datagram":
			_, _, err = DecodeDatagram(data)
		case "control":
			var open Open
			err = ReadControl(bytes.NewReader(data), &open)
		case "capsule":
			_, err = ReadCapsule(bytes.NewReader(data))
		}
		if err == nil {
			t.Fatalf("accepted invalid fixture %s", item.Name)
		}
	}
}

func TestControlRejectsAmbiguousJSONAndBoundsAllocation(t *testing.T) {
	for _, body := range []string{
		`{"version":1,"mode":"ip","mode":"tcp"}`,
		`{"version":1,"extra":{"token":"a","token":"b"}}`,
		`{"version":1} {"version":2}`,
		`null`, `[]`, "{\"token\":\"\xff\"}",
	} {
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		frame = append(frame, body...)
		var open Open
		if err := ReadControl(bytes.NewReader(frame), &open); err == nil {
			t.Errorf("accepted ambiguous JSON %q", body)
		}
	}
	var open Open
	if err := ReadControl(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), &open); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized length: %v", err)
	}
	if _, err := AppendVarint(nil, MaxVarint+1); err == nil {
		t.Fatal("accepted overflowing varint")
	}
	if got, _, err := ConsumeVarint([]byte{0x40, 0x01}); err != nil || got != 1 {
		t.Fatalf("legal nonminimal varint rejected: %d %v", got, err)
	}
}

func TestReplySeparatesNativeAndHTTPContextSpaces(t *testing.T) {
	open := Open{Version: Version, Mode: "udp", Target: "example.com:53"}
	reply := Reply{Version: Version, Status: "ok", ContextID: 1}
	if err := ValidateReply(open, reply); err != nil {
		t.Fatal(err)
	}
	if err := ValidateHTTPReply(open, reply); err == nil {
		t.Fatal("HTTP request inherited connection-scoped UDP ID")
	}
	reply.ContextID = 0
	if err := ValidateHTTPReply(open, reply); err != nil {
		t.Fatal(err)
	}
	if err := ValidateReply(open, reply); err == nil {
		t.Fatal("native UDP accepted IP-reserved context zero")
	}
	ip := Open{Version: Version, Mode: "ip", MTU: 1280}
	if err := ValidateReply(ip, Reply{Version: Version, Status: "ok", MTU: 1200, Addresses: []string{"fd00::2/128"}}); err == nil {
		t.Fatal("accepted IPv6 below its link MTU")
	}
	if err := ValidateReply(ip, Reply{Version: Version, Status: "error", Code: "permission_denied"}); err == nil {
		t.Fatal("error reply accepted as session establishment")
	}
}

func TestAddressRequestsAndRouteReplacementPayloads(t *testing.T) {
	answers, err := AnswerAddressRequest([]Address{{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")}, {RequestID: 2, Prefix: netip.MustParsePrefix("::/128")}}, []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")})
	if err != nil || len(answers) != 3 || answers[1].RequestID != 1 || answers[1].Prefix.String() != "10.77.0.2/32" || answers[2].RequestID != 2 || answers[2].Prefix.String() != "::/128" {
		t.Fatalf("request answers: %+v %v", answers, err)
	}
	if _, err := EncodeAddresses([]Address{{Prefix: netip.MustParsePrefix("10.0.0.1/24")}}); err == nil {
		t.Fatal("address capsule accepted host bits in assigned prefix")
	}
	if err := ValidateAddressRequest(nil); err == nil {
		t.Fatal("empty address request accepted")
	}
	routes, err := RoutesFromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("10.0.0.0/25")})
	if err != nil || len(routes) != 1 || routes[0].StartIP.String() != "10.0.0.0" || routes[0].EndIP.String() != "10.0.1.255" {
		t.Fatalf("merged ranges: %+v %v", routes, err)
	}
	bad := []Route{{StartIP: netip.MustParseAddr("10.0.0.0"), EndIP: netip.MustParseAddr("10.0.0.255")}, {StartIP: netip.MustParseAddr("10.0.0.8"), EndIP: netip.MustParseAddr("10.0.0.9"), IPProtocol: 6}}
	if _, err := EncodeRoutes(bad); err == nil {
		t.Fatal("overlapping all-protocol route accepted")
	}
	if payload, err := EncodeAddresses(nil); err != nil || len(payload) != 0 {
		t.Fatal("empty ADDRESS_ASSIGN must withdraw all prior addresses")
	}
}

func TestPathsPreserveIPv6AndRejectSegmentInjection(t *testing.T) {
	for _, target := range []string{"example.com:53", "192.0.2.1:443", "[2001:db8::1]:443"} {
		for _, mode := range []string{"tcp", "udp"} {
			path, err := BuildTargetPath(mode, target)
			if err != nil {
				t.Fatal(err)
			}
			gotMode, gotTarget, err := ParseTargetPath(path)
			if err != nil || gotMode != mode || gotTarget != target {
				t.Fatalf("path round trip %s: %s %s %v", path, gotMode, gotTarget, err)
			}
		}
	}
	for _, path := range []string{"/.well-known/masque/udp/host%2Fevil/53/", "/.well-known/masque/udp/host/0/", "/.well-known/masque/udp/host/53/extra", "/.well-known/masque/udp/%ZZ/53/"} {
		if _, _, err := ParseTargetPath(path); err == nil {
			t.Errorf("accepted injected path %q", path)
		}
	}
}

func TestAddressMappingPreservesUDPChecksumsAndIsReversible(t *testing.T) {
	for _, fixture := range loadFixtures(t).IPPackets {
		t.Run(fixture.Name, func(t *testing.T) {
			original := unhex(t, fixture.Hex)
			src, dst := netip.MustParseAddr("10.88.0.2"), netip.MustParseAddr("203.0.113.9")
			if fixture.Version == 6 {
				src, dst = netip.MustParseAddr("fd01::7"), netip.MustParseAddr("2001:db8:2::9")
			}
			mapped, err := UpdateIPAddresses(original, src, dst)
			if err != nil {
				t.Fatal(err)
			}
			parsed, _ := ParseIPPacket(mapped)
			if parsed.SrcIP != src || parsed.DstIP != dst || !bytes.Equal(original, unhex(t, fixture.Hex)) {
				t.Fatal("address mapping mutated input or wrong address")
			}
			pseudo := append(append([]byte(nil), src.AsSlice()...), dst.AsSlice()...)
			if fixture.Version == 4 {
				if InternetChecksum(mapped[:parsed.HeaderLength]) != 0 {
					t.Fatal("invalid IPv4 header checksum")
				}
				pseudo = append(pseudo, 0, parsed.Protocol, byte(len(parsed.Payload)>>8), byte(len(parsed.Payload)))
			} else {
				pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(parsed.Payload)))
				pseudo = append(pseudo, 0, 0, 0, parsed.Protocol)
			}
			if InternetChecksum(append(pseudo, parsed.Payload...)) != 0 {
				t.Fatal("rewritten UDP pseudo-header checksum is invalid")
			}
			reversed, err := UpdateIPAddresses(mapped, netip.MustParseAddr(fixture.SrcIP), netip.MustParseAddr(fixture.DstIP))
			if err != nil || !bytes.Equal(reversed, original) {
				t.Fatalf("reverse address mapping lost packet bytes: %v", err)
			}
		})
	}
}

func TestAddressMappingRejectsUnsupportedPacketsWithoutCorruption(t *testing.T) {
	packet := unhex(t, loadFixtures(t).IPPackets[0].Hex)
	packet[6] = 0x20 // More fragments; a stateless mapper has no flow context.
	before := append([]byte(nil), packet...)
	if _, err := UpdateIPAddresses(packet, netip.MustParseAddr("10.99.0.2"), netip.Addr{}); !errors.Is(err, ErrUnsupportedNAT) {
		t.Fatalf("fragmented packet was not rejected: %v", err)
	}
	if !bytes.Equal(packet, before) {
		t.Fatal("failure mutated original packet")
	}
	packet[2], packet[3] = 0, 20
	if _, err := ParseIPPacket(packet); err == nil {
		t.Fatal("accepted inconsistent IP total length")
	}
}

func TestICMPQuotedFlowsAndAddressMappingGolden(t *testing.T) {
	for _, fixture := range loadFixtures(t).ICMPErrors {
		t.Run(fixture.Name, func(t *testing.T) {
			raw := unhex(t, fixture.Hex)
			quoted, isError, err := ICMPQuotedPacket(raw)
			if err != nil || !isError || quoted.SrcIP.String() != fixture.QuotedSrc || quoted.DstIP.String() != fixture.QuotedDst || quoted.Network != fixture.Network || quoted.SrcPort != fixture.SrcPort || quoted.DstPort != fixture.DstPort {
				t.Fatalf("quoted flow: %+v %v %v", quoted, isError, err)
			}
			mapped, err := UpdateIPAddresses(raw, netip.Addr{}, netip.MustParseAddr(fixture.RewriteDst))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(mapped, unhex(t, fixture.MappedHex)) {
				t.Fatalf("ICMP mapping differs from independently checksummed packet:\ngot %x\nwant %s", mapped, fixture.MappedHex)
			}
			if !bytes.Equal(raw, unhex(t, fixture.Hex)) {
				t.Fatal("ICMP mapping changed caller-owned data")
			}
			outer, _ := ParseIPPacket(mapped)
			quote := outer.Payload[8:]
			originalLength := int(binary.BigEndian.Uint16(quote[2:4]))
			if outer.Version == 6 {
				originalLength = 40 + int(binary.BigEndian.Uint16(quote[4:6]))
			}
			if originalLength != fixture.QuotedTotalLength || len(quote) != fixture.QuoteLength {
				t.Fatal("ICMP quote length was rewritten as though it were a full packet")
			}
			// The same mapping is reversible even when a TCP checksum is absent
			// from a short ICMP quotation; no bytes may be fabricated.
			reversed, err := UpdateIPAddresses(mapped, netip.Addr{}, netip.MustParseAddr(fixture.QuotedSrc))
			if err != nil || !bytes.Equal(reversed, raw) {
				t.Fatalf("ICMP reverse mapping: %v", err)
			}
		})
	}
}

func TestICMPMalformedAndPartiallyQuotedChecksums(t *testing.T) {
	fixture := loadFixtures(t).ICMPErrors[0]
	packet := unhex(t, fixture.Hex)
	// A complete quoted IPv4 header with only three port bytes is not enough
	// to identify a TCP/UDP flow. The outer framing remains well formed.
	short := append([]byte(nil), packet[:20+8+20+3]...)
	binary.BigEndian.PutUint16(short[2:4], uint16(len(short)))
	if _, isError, err := ICMPQuotedPacket(short); !isError || err == nil {
		t.Fatalf("incomplete quoted ports accepted: %v %v", isError, err)
	}
	// A one-byte checksum quotation cannot be translated correctly.
	partial := append([]byte(nil), packet[:len(packet)-1]...)
	binary.BigEndian.PutUint16(partial[2:4], uint16(len(partial)))
	if _, err := UpdateIPAddresses(partial, netip.Addr{}, netip.MustParseAddr(fixture.RewriteDst)); !errors.Is(err, ErrUnsupportedNAT) {
		t.Fatalf("partially quoted UDP checksum accepted: %v", err)
	}
	normal := unhex(t, loadFixtures(t).IPPackets[0].Hex)
	if _, isError, err := ICMPQuotedPacket(normal); err != nil || isError {
		t.Fatalf("ordinary UDP classified as ICMP error: %v %v", isError, err)
	}
}

func FuzzWireDecoders(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{0x40, 0x01})
	f.Add([]byte{1, 7, 0, 4, 10, 0, 0, 2, 32})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = DecodeDatagram(data)
		_, _ = ReadCapsule(bytes.NewReader(data))
		_, _ = DecodeAddresses(data)
		_, _ = DecodeRoutes(data)
		_, _ = ParseIPPacket(data)
		_, _, _ = ICMPQuotedPacket(data)
		var open Open
		_ = ReadControl(bytes.NewReader(data), &open)
	})
}
