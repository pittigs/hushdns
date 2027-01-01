//! Small edits on encoded DNS messages that fit one shared upstream reply to
//! the client asking: transaction ID, spelling of the name, EDNS and size.
//! Working on bytes leaves records hickory does not know untouched.

use hickory_proto::op::Message;

const HEADER_LEN: usize = 12;
const TYPE_OPT: u16 = 41;
/// UDP payload size we announce to clients and upstreams (DNS Flag Day 2020).
pub const EDNS_PAYLOAD: u16 = 1232;
/// What a client without EDNS can receive over UDP (RFC 1035).
const PLAIN_UDP_LIMIT: u16 = 512;
const MAX_UDP_REPLY: u16 = 4096;

fn read_u16(packet: &[u8], pos: usize) -> Option<u16> {
    let bytes = packet.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn write_u16(packet: &mut [u8], pos: usize, value: u16) {
    packet[pos..pos + 2].copy_from_slice(&value.to_be_bytes());
}

/// Position after the (possibly compressed) name at `pos`.
fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        match *packet.get(pos)? {
            0 => return Some(pos + 1),
            len if len >= 0xC0 => return Some(pos + 2),
            len => pos += usize::from(len) + 1,
        }
    }
}

/// End of the question section, if it holds exactly one question.
fn question_end(packet: &[u8]) -> Option<usize> {
    if read_u16(packet, 4)? != 1 {
        return None;
    }
    let end = skip_name(packet, HEADER_LEN)? + 4;
    (end <= packet.len()).then_some(end)
}

/// Start and end of the OPT record, if there is one.
fn find_opt(packet: &[u8]) -> Option<(usize, usize)> {
    let mut pos = question_end(packet)?;
    let records: usize = [6, 8, 10]
        .iter()
        .map(|p| read_u16(packet, *p).map(usize::from))
        .sum::<Option<usize>>()?;
    for _ in 0..records {
        let fixed = skip_name(packet, pos)?;
        let end = fixed + 10 + usize::from(read_u16(packet, fixed + 8)?);
        if end > packet.len() {
            return None;
        }
        if read_u16(packet, fixed)? == TYPE_OPT {
            return Some((pos, end));
        }
        pos = end;
    }
    None
}

/// Remove the OPT record. It only concerns one hop (RFC 6891, 6.1.1), so it
/// must not be cached or passed on.
pub fn strip_opt(mut packet: Vec<u8>) -> Vec<u8> {
    let Some((start, end)) = find_opt(&packet) else {
        return packet;
    };
    if end == packet.len() {
        let count = read_u16(&packet, 10).unwrap_or(1);
        packet.truncate(start);
        write_u16(&mut packet, 10, count.saturating_sub(1));
        return packet;
    }
    // Records follow whose compressed names may point past the gap: re-encode.
    let reencoded = Message::from_vec(&packet).ok().and_then(|mut msg| {
        msg.edns = None;
        msg.to_vec().ok()
    });
    reencoded.unwrap_or(packet)
}

fn append_opt(packet: &mut Vec<u8>, dnssec_ok: bool) {
    let count = read_u16(packet, 10).unwrap_or(0);
    write_u16(packet, 10, count + 1);
    packet.push(0); // root name
    packet.extend_from_slice(&TYPE_OPT.to_be_bytes());
    packet.extend_from_slice(&EDNS_PAYLOAD.to_be_bytes());
    packet.extend_from_slice(&[0, 0]); // extended RCODE, version
    packet.extend_from_slice(&[if dnssec_ok { 0x80 } else { 0 }, 0]);
    packet.extend_from_slice(&[0, 0]); // no options
}

/// Turn `reply` (without OPT) into the answer to exactly this request.
/// `udp` limits the size to what the client can receive; a longer reply is
/// cut down to the question with TC=1, which makes the client ask over TCP.
pub fn fit_reply(
    mut reply: Vec<u8>,
    request: &Message,
    request_packet: &[u8],
    udp: bool,
) -> Vec<u8> {
    if reply.len() < HEADER_LEN || request_packet.len() < HEADER_LEN {
        return reply;
    }
    reply[..2].copy_from_slice(&request_packet[..2]);

    // Same name in the client's upper/lower case (clients may verify it).
    if let (Some(a), Some(b)) = (question_end(&reply), question_end(request_packet)) {
        if a == b && reply[HEADER_LEN..a].eq_ignore_ascii_case(&request_packet[HEADER_LEN..b]) {
            reply[HEADER_LEN..a].copy_from_slice(&request_packet[HEADER_LEN..b]);
        }
    }

    let edns = request.edns.as_ref();
    let dnssec_ok = edns.is_some_and(|e| e.flags().dnssec_ok);
    if !dnssec_ok && !request.metadata.authentic_data {
        reply[3] &= !0x20; // AD only for clients that ask for it (RFC 6840, 5.8)
    }
    let mut out = reply;
    if udp {
        let limit = edns
            .map_or(PLAIN_UDP_LIMIT, |e| e.max_payload())
            .clamp(PLAIN_UDP_LIMIT, MAX_UDP_REPLY);
        let opt_len = if edns.is_some() { 11 } else { 0 };
        if out.len() + opt_len > usize::from(limit) {
            out.truncate(question_end(&out).unwrap_or(HEADER_LEN));
            if out.len() == HEADER_LEN {
                write_u16(&mut out, 4, 0);
            }
            for count in [6, 8, 10] {
                write_u16(&mut out, count, 0);
            }
            out[2] |= 0x02;
        }
    }
    if edns.is_some() {
        append_opt(&mut out, dnssec_ok);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{query_packet, response};
    use hickory_proto::op::{Edns, ResponseCode};
    use hickory_proto::rr::rdata::{A, TXT};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    fn request(name: &str, edns: Option<(u16, bool)>) -> (Message, Vec<u8>) {
        let mut msg = Message::from_vec(&query_packet(name, RecordType::A, 0x4242)).unwrap();
        if let Some((payload, dnssec_ok)) = edns {
            let mut e = Edns::new();
            e.set_max_payload(payload);
            e.set_dnssec_ok(dnssec_ok);
            msg.set_edns(e);
        }
        let packet = msg.to_vec().unwrap();
        (msg, packet)
    }

    fn reply(name: &str, txt_bytes: usize) -> Message {
        let (req, _) = request(name, None);
        let bytes = response(&req, ResponseCode::NoError, Some([1, 2, 3, 4].into()), 60);
        let mut msg = Message::from_vec(&bytes).unwrap();
        for _ in 0..txt_bytes / 200 {
            msg.add_answer(Record::from_rdata(
                Name::from_ascii(name).unwrap(),
                60,
                RData::TXT(TXT::try_new([vec![b'x'; 200]].into_iter()).unwrap()),
            ));
        }
        msg
    }

    #[test]
    fn strips_opt_at_the_end_and_in_the_middle() {
        let mut msg = reply("a.test.", 0);
        let plain = msg.to_vec().unwrap();
        msg.set_edns(Edns::new());
        let with_opt = msg.to_vec().unwrap();
        assert_ne!(plain, with_opt);
        assert_eq!(strip_opt(with_opt.clone()), plain);
        assert_eq!(strip_opt(plain.clone()), plain);

        // Another additional record after the OPT
        let extra = Record::from_rdata(
            Name::from_ascii("ns.test.").unwrap(),
            60,
            RData::A(A::new(9, 9, 9, 9)),
        );
        let mut bytes = with_opt;
        bytes.extend_from_slice(b"\x02ns\x04test\0\0\x01\0\x01\0\0\0\x3c\0\x04\x09\x09\x09\x09");
        write_u16(&mut bytes, 10, 2);
        let stripped = Message::from_vec(&strip_opt(bytes)).unwrap();
        assert!(stripped.edns.is_none());
        assert_eq!(stripped.additionals, [extra]);
    }

    #[test]
    fn reply_takes_over_id_spelling_and_edns_of_the_request() {
        let shared = reply("host.example.", 0).to_vec().unwrap();
        let (req, packet) = request("HoSt.ExAmPlE.", None);
        let out = Message::from_vec(&fit_reply(shared.clone(), &req, &packet, true)).unwrap();
        assert_eq!(out.metadata.id, 0x4242);
        assert_eq!(out.queries[0].name().to_ascii(), "HoSt.ExAmPlE.");
        assert!(out.edns.is_none());
        assert_eq!(out.answers.len(), 1);

        let (req, packet) = request("host.example.", Some((1232, true)));
        let out = Message::from_vec(&fit_reply(shared, &req, &packet, true)).unwrap();
        assert!(out.edns.unwrap().flags().dnssec_ok);
    }

    #[test]
    fn long_udp_replies_are_truncated_to_the_clients_limit() {
        let shared = reply("big.test.", 1000).to_vec().unwrap();
        for (edns, fits) in [
            (None, false),
            (Some((800, false)), false),
            (Some((1400, false)), true),
        ] {
            let (req, packet) = request("big.test.", edns);
            let bytes = fit_reply(shared.clone(), &req, &packet, true);
            let out = Message::from_vec(&bytes).unwrap();
            assert_eq!(out.metadata.truncation, !fits, "{edns:?}");
            assert_eq!(out.answers.is_empty(), !fits, "{edns:?}");
            assert_eq!(out.queries.len(), 1);
            assert_eq!(out.edns.is_some(), edns.is_some());

            let tcp = Message::from_vec(&fit_reply(shared.clone(), &req, &packet, false)).unwrap();
            assert!(!tcp.metadata.truncation);
            assert_eq!(tcp.answers.len(), 6);
        }
    }

    #[test]
    fn broken_packets_do_not_panic() {
        let (req, packet) = request("a.test.", Some((1232, false)));
        let good = {
            let mut m = reply("a.test.", 400);
            m.set_edns(Edns::new());
            m.to_vec().unwrap()
        };
        for len in 0..good.len() {
            let cut = good[..len].to_vec();
            fit_reply(strip_opt(cut), &req, &packet, true);
        }
        for pos in 0..good.len() {
            let mut bytes = good.clone();
            bytes[pos] = 0xFF;
            fit_reply(strip_opt(bytes), &req, &packet, true);
        }
    }
}
