use gsmlg_vpn_protocol::*;
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vpn/testdata/wire.json"),
        )
        .unwrap(),
    )
    .unwrap()
}
fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn shared_go_rust_wire_vectors() {
    let root = fixture();
    for case in root["controls"].as_array().unwrap() {
        let encoded = hex(case["frame_hex"].as_str().unwrap());
        if case["kind"] == "open" {
            let value: Open = serde_json::from_value(case["object"].clone()).unwrap();
            value.validate().unwrap();
            assert_eq!(decode_control::<Open>(&encoded).unwrap(), value);
            assert_eq!(encode_control(&value).unwrap(), encoded);
        } else {
            let value: Reply = serde_json::from_value(case["object"].clone()).unwrap();
            value.validate().unwrap();
            assert_eq!(decode_control::<Reply>(&encoded).unwrap(), value);
            assert_eq!(encode_control(&value).unwrap(), encoded);
        }
    }
    for case in root["varints"].as_array().unwrap() {
        let value = case["value"].as_str().unwrap().parse().unwrap();
        let expected = hex(case["hex"].as_str().unwrap());
        let mut output = vec![];
        encode_varint(value, &mut output).unwrap();
        assert_eq!(output, expected);
        assert_eq!(decode_varint(&output).unwrap(), (value, output.len()));
    }
    for case in root["datagrams"].as_array().unwrap() {
        let id = case["context_id"].as_u64().unwrap();
        let payload = hex(case["payload_hex"].as_str().unwrap());
        let expected = hex(case["hex"].as_str().unwrap());
        assert_eq!(datagram(id, &payload).unwrap(), expected);
        assert_eq!(parse_datagram(&expected).unwrap(), (id, payload.as_slice()));
    }
    for case in root["capsules"].as_array().unwrap() {
        let kind = case["type"].as_u64().unwrap();
        let payload = hex(case["payload_hex"].as_str().unwrap());
        let expected = hex(case["hex"].as_str().unwrap());
        assert_eq!(capsule(kind, &payload).unwrap(), expected);
        assert_eq!(
            parse_capsule(&expected).unwrap(),
            (kind, payload.as_slice(), expected.len())
        );
    }
    for case in root["addresses"].as_array().unwrap() {
        let addresses: Vec<_> = case["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| Address {
                request_id: item["request_id"].as_u64().unwrap(),
                prefix: item["prefix"].as_str().unwrap().parse().unwrap(),
            })
            .collect();
        let expected = hex(case["payload_hex"].as_str().unwrap());
        assert_eq!(encode_addresses(&addresses).unwrap(), expected);
        assert_eq!(decode_addresses(&expected).unwrap(), addresses);
    }
    for case in root["routes"].as_array().unwrap() {
        let routes: Vec<_> = case["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| Route {
                start_ip: item["start_ip"].as_str().unwrap().parse().unwrap(),
                end_ip: item["end_ip"].as_str().unwrap().parse().unwrap(),
                ip_protocol: item["ip_protocol"].as_u64().unwrap() as u8,
            })
            .collect();
        let expected = hex(case["payload_hex"].as_str().unwrap());
        assert_eq!(encode_routes(&routes).unwrap(), expected);
        assert_eq!(decode_routes(&expected).unwrap(), routes);
    }
    for case in root["ip_packets"].as_array().unwrap() {
        let packet = hex(case["hex"].as_str().unwrap());
        let parsed = parse_ip(&packet).unwrap();
        assert_eq!(
            parsed.flow.src.to_string(),
            case["src_ip"].as_str().unwrap()
        );
        assert_eq!(
            parsed.flow.dst.to_string(),
            case["dst_ip"].as_str().unwrap()
        );
        assert_eq!(parsed.network, case["network"].as_str().unwrap());
        assert_eq!(
            parsed.flow.src_port as u64,
            case["src_port"].as_u64().unwrap()
        );
        assert_eq!(
            parsed.flow.dst_port as u64,
            case["dst_port"].as_u64().unwrap()
        );
    }
    for case in root["invalid"].as_array().unwrap() {
        let data = hex(case["hex"].as_str().unwrap());
        let failed = match case["kind"].as_str().unwrap() {
            "control" => decode_control::<Value>(&data).is_err(),
            "varint" => decode_varint(&data).is_err(),
            "datagram" => parse_datagram(&data).is_err(),
            "capsule" => parse_capsule(&data).is_err(),
            _ => panic!("unhandled shared invalid fixture"),
        };
        assert!(failed, "{}", case["name"]);
    }
}
#[test]
fn address_mapping_preserves_ipv4_ipv6_udp_checksums() {
    for case in fixture()["ip_packets"].as_array().unwrap() {
        let packet = hex(case["hex"].as_str().unwrap());
        let parsed = parse_ip(&packet).unwrap();
        let source = if parsed.flow.src.is_ipv4() {
            "10.99.0.7"
        } else {
            "fd99::7"
        }
        .parse()
        .unwrap();
        let mapped = rewrite_addresses(&packet, Some(source), None).unwrap();
        let updated = parse_ip(&mapped).unwrap();
        assert_eq!(updated.flow.src, source);
        if source.is_ipv4() {
            assert_eq!(internet_checksum(&mapped[..updated.header_len]), 0);
        }
        let mut pseudo = vec![];
        match source {
            std::net::IpAddr::V4(ip) => {
                pseudo.extend_from_slice(&ip.octets());
                let std::net::IpAddr::V4(dst) = updated.flow.dst else {
                    panic!()
                };
                pseudo.extend_from_slice(&dst.octets());
                pseudo.extend_from_slice(&[0, 17]);
                pseudo
                    .extend_from_slice(&((mapped.len() - updated.header_len) as u16).to_be_bytes());
            }
            std::net::IpAddr::V6(ip) => {
                pseudo.extend_from_slice(&ip.octets());
                let std::net::IpAddr::V6(dst) = updated.flow.dst else {
                    panic!()
                };
                pseudo.extend_from_slice(&dst.octets());
                pseudo
                    .extend_from_slice(&((mapped.len() - updated.header_len) as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 17]);
            }
        }
        pseudo.extend_from_slice(&mapped[updated.header_len..]);
        assert_eq!(internet_checksum(&pseudo), 0);
        assert_eq!(
            rewrite_addresses(&mapped, Some(parsed.flow.src), None).unwrap(),
            packet
        );
    }
}
#[test]
fn ambiguous_control_keys_and_unsafe_mappings_are_rejected() {
    for body in [
        br#"{"version":1,"version":1,"status":"ok"}"#.as_slice(),
        br#"{"version":1,"status":"ok","Status":"error"}"#.as_slice(),
        br#"{"version":1,"status":"ok","future":1,"future":2}"#.as_slice(),
    ] {
        assert!(decode_json::<Reply>(body).is_err());
    }
    let mut packet = hex(fixture()["ip_packets"][0]["hex"].as_str().unwrap());
    packet[6] |= 0x20;
    assert!(rewrite_addresses(&packet, Some("10.9.0.2".parse().unwrap()), None).is_err());
    assert_eq!(rewrite_addresses(&packet, None, None).unwrap(), packet);
}

#[test]
fn shared_icmp_error_mapping_preserves_quotes_and_checksums() {
    for case in fixture()["icmp_errors"].as_array().unwrap() {
        let packet = hex(case["hex"].as_str().unwrap());
        let quote = icmp_quoted_packet(&packet).unwrap().unwrap();
        assert_eq!(
            quote.flow.src.to_string(),
            case["quoted_src"].as_str().unwrap()
        );
        assert_eq!(
            quote.flow.dst.to_string(),
            case["quoted_dst"].as_str().unwrap()
        );
        assert_eq!(quote.network, case["network"].as_str().unwrap());
        assert_eq!(
            quote.flow.src_port as u64,
            case["src_port"].as_u64().unwrap()
        );
        assert_eq!(
            quote.flow.dst_port as u64,
            case["dst_port"].as_u64().unwrap()
        );
        let mapped = rewrite_addresses(
            &packet,
            None,
            Some(case["rewrite_dst"].as_str().unwrap().parse().unwrap()),
        )
        .unwrap();
        assert_eq!(
            mapped,
            hex(case["mapped_hex"].as_str().unwrap()),
            "{}",
            case["name"]
        );
        let parsed = parse_ip(&mapped).unwrap();
        let offset = parsed.header_len + 8;
        let length = if parsed.flow.dst.is_ipv4() {
            u16::from_be_bytes([mapped[offset + 2], mapped[offset + 3]]) as u64
        } else {
            u16::from_be_bytes([mapped[offset + 4], mapped[offset + 5]]) as u64 + 40
        };
        assert_eq!(length, case["quoted_total_length"].as_u64().unwrap());
    }
}
