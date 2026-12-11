//! Protocol-v7 directional measurement probe/reply codec.
//!
//! The sender and receiver timestamps belong to their respective local
//! monotonic clock domains. They must never be subtracted cross-host; only
//! same-direction interval deltas are used for delay variation.

pub const CONTROL_KIND_MEASUREMENT_PROBE: u8 = 0x08;
pub const CONTROL_KIND_MEASUREMENT_REPLY: u8 = 0x09;
pub const MEASUREMENT_PROBE_WIRE_LEN: usize = 30;

const OFF_KIND: usize = 0;
const OFF_FLAGS: usize = 1;
const OFF_EPOCH: usize = 2;
const OFF_SEQUENCE: usize = 6;
const OFF_REPLY_ON: usize = 10;
const OFF_SEND_NS: usize = 14;
const OFF_REPLY_SEND_NS: usize = 22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeasurementProbeFrame {
    pub kind: u8,
    pub epoch: u32,
    pub sequence: u32,
    pub reply_on: u32,
    pub send_ns: u64,
    pub reply_send_ns: u64,
}

pub fn append_measurement_probe_frame(dst: &mut Vec<u8>, epoch: u32, sequence: u32, reply_on: u32) {
    let start = dst.len();
    dst.resize(start + MEASUREMENT_PROBE_WIRE_LEN, 0);
    dst[start + OFF_KIND] = CONTROL_KIND_MEASUREMENT_PROBE;
    dst[start + OFF_EPOCH..start + OFF_EPOCH + 4].copy_from_slice(&epoch.to_be_bytes());
    dst[start + OFF_SEQUENCE..start + OFF_SEQUENCE + 4].copy_from_slice(&sequence.to_be_bytes());
    dst[start + OFF_REPLY_ON..start + OFF_REPLY_ON + 4].copy_from_slice(&reply_on.to_be_bytes());
}

pub fn append_measurement_reply_frame(
    dst: &mut Vec<u8>,
    epoch: u32,
    sequence: u32,
    send_ns: u64,
) {
    let start = dst.len();
    dst.resize(start + MEASUREMENT_PROBE_WIRE_LEN, 0);
    dst[start + OFF_KIND] = CONTROL_KIND_MEASUREMENT_REPLY;
    dst[start + OFF_EPOCH..start + OFF_EPOCH + 4].copy_from_slice(&epoch.to_be_bytes());
    dst[start + OFF_SEQUENCE..start + OFF_SEQUENCE + 4].copy_from_slice(&sequence.to_be_bytes());
    dst[start + OFF_SEND_NS..start + OFF_SEND_NS + 8].copy_from_slice(&send_ns.to_be_bytes());
}

pub fn parse_measurement_probe_frame(payload: &[u8]) -> Result<MeasurementProbeFrame, &'static str> {
    if payload.len() != MEASUREMENT_PROBE_WIRE_LEN || payload[OFF_FLAGS] != 0 {
        return Err("malformed directional measurement frame: length/flags");
    }
    let kind = payload[OFF_KIND];
    if kind != CONTROL_KIND_MEASUREMENT_PROBE && kind != CONTROL_KIND_MEASUREMENT_REPLY {
        return Err("malformed directional measurement frame: kind");
    }
    let epoch = u32::from_be_bytes(payload[OFF_EPOCH..OFF_EPOCH + 4].try_into().unwrap());
    let sequence = u32::from_be_bytes(payload[OFF_SEQUENCE..OFF_SEQUENCE + 4].try_into().unwrap());
    let reply_on = u32::from_be_bytes(payload[OFF_REPLY_ON..OFF_REPLY_ON + 4].try_into().unwrap());
    let send_ns = u64::from_be_bytes(payload[OFF_SEND_NS..OFF_SEND_NS + 8].try_into().unwrap());
    let reply_send_ns =
        u64::from_be_bytes(payload[OFF_REPLY_SEND_NS..OFF_REPLY_SEND_NS + 8].try_into().unwrap());
    if epoch == 0 || sequence == 0 || send_ns == 0 {
        return Err("malformed directional measurement frame: zero identity/timestamp");
    }
    if kind == CONTROL_KIND_MEASUREMENT_PROBE && reply_send_ns != 0 {
        return Err("malformed directional measurement probe: reply timestamp set");
    }
    if kind == CONTROL_KIND_MEASUREMENT_REPLY && (reply_on != 0 || reply_send_ns == 0) {
        return Err("malformed directional measurement reply: reply fields");
    }
    Ok(MeasurementProbeFrame { kind, epoch, sequence, reply_on, send_ns, reply_send_ns })
}

pub fn patch_measurement_send_ts_at(send_buffer: &mut [u8], frame_start: usize, now_ns: u64) {
    patch_timestamp(send_buffer, frame_start, OFF_SEND_NS, now_ns);
}

pub fn patch_measurement_reply_ts_at(send_buffer: &mut [u8], frame_start: usize, now_ns: u64) {
    patch_timestamp(send_buffer, frame_start, OFF_REPLY_SEND_NS, now_ns);
}

fn patch_timestamp(send_buffer: &mut [u8], frame_start: usize, field_offset: usize, now_ns: u64) {
    let off = frame_start + 10 + field_offset;
    if off + 8 <= send_buffer.len() {
        send_buffer[off..off + 8].copy_from_slice(&now_ns.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measurement_probe_and_reply_match_go_golden_vectors() {
        let mut probe = vec![0u8; 10];
        append_measurement_probe_frame(&mut probe, 0x0102_0304, 0x0506_0708, 3);
        patch_measurement_send_ts_at(&mut probe, 0, 0x1112_1314_1516_1718);
        assert_eq!(
            hex::encode(&probe[10..]),
            "080001020304050607080000000311121314151617180000000000000000"
        );
        let parsed = parse_measurement_probe_frame(&probe[10..]).unwrap();
        assert_eq!(parsed.kind, CONTROL_KIND_MEASUREMENT_PROBE);
        assert_eq!(parsed.epoch, 0x0102_0304);
        assert_eq!(parsed.sequence, 0x0506_0708);
        assert_eq!(parsed.reply_on, 3);
        assert_eq!(parsed.send_ns, 0x1112_1314_1516_1718);

        let mut reply = vec![0u8; 10];
        append_measurement_reply_frame(&mut reply, 0x0102_0304, 0x0506_0708, 0x1112_1314_1516_1718);
        patch_measurement_reply_ts_at(&mut reply, 0, 0x2122_2324_2526_2728);
        assert_eq!(
            hex::encode(&reply[10..]),
            "090001020304050607080000000011121314151617182122232425262728"
        );
        let parsed = parse_measurement_probe_frame(&reply[10..]).unwrap();
        assert_eq!(parsed.kind, CONTROL_KIND_MEASUREMENT_REPLY);
        assert_eq!(parsed.reply_send_ns, 0x2122_2324_2526_2728);
    }

    #[test]
    fn malformed_measurement_frames_are_rejected() {
        let mut frame = Vec::new();
        append_measurement_probe_frame(&mut frame, 1, 1, 0);
        assert!(parse_measurement_probe_frame(&frame[..frame.len() - 1]).is_err());
        frame[1] = 1;
        assert!(parse_measurement_probe_frame(&frame).is_err());
        let mut zero_epoch = Vec::new();
        append_measurement_probe_frame(&mut zero_epoch, 0, 1, 0);
        assert!(parse_measurement_probe_frame(&zero_epoch).is_err());
    }
}
