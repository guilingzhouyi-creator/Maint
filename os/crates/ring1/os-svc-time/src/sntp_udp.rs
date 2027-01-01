//! Zero-heap isolated IPv4/UDP 76 B datagram transport adapter bridging `os-svc-time`
//! (`TimeSyncTransportPort`) to minimal raw network frames (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! `0 B` `.data`, zero periodic polling, strict RFC 791/768 checksum + endpoint verification).

use os_abi::clock_abi::{
    SNTP_IPV4_UDP_FRAME_BYTES, SNTP_MINIMAL_PACKET_BYTES, SntpUdpEndpoint, SntpUdpFrame,
    TimeSyncTransportPort,
};
use os_abi::error::KernelErrorCode;

/// Isolated zero-heap IPv4/UDP single-shot SNTPv4 wire adapter (`76 B` exact TX/RX).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpIpv4Transport {
    pub endpoint: SntpUdpEndpoint,
    pub link_online: bool,
    tx_pending: bool,
    rx_pending: bool,
    tx_frame: [u8; SNTP_IPV4_UDP_FRAME_BYTES],
    rx_sntp: [u8; SNTP_MINIMAL_PACKET_BYTES],
    pub tx_frames_emitted: u32,
    pub rx_frames_accepted: u32,
    pub rx_frames_rejected: u32,
}

impl SntpIpv4Transport {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        endpoint: SntpUdpEndpoint {
            local_ipv4: [0; 4],
            server_ipv4: [0; 4],
            local_port: 0,
        },
        link_online: false,
        tx_pending: false,
        rx_pending: false,
        tx_frame: [0; SNTP_IPV4_UDP_FRAME_BYTES],
        rx_sntp: [0; SNTP_MINIMAL_PACKET_BYTES],
        tx_frames_emitted: 0,
        rx_frames_accepted: 0,
        rx_frames_rejected: 0,
    };

    #[must_use]
    pub const fn new(endpoint: SntpUdpEndpoint, link_online: bool) -> Self {
        Self {
            endpoint,
            link_online,
            ..Self::ZERO
        }
    }

    /// Set link/route availability (clears stale pending TX/RX when link drops offline).
    pub fn set_link_online(&mut self, online: bool) {
        self.link_online = online;
        if !online {
            self.tx_pending = false;
            self.rx_pending = false;
        }
    }

    /// Dequeue the single 76 B IPv4/UDP/SNTPv4 request datagram emitted for wire transmission.
    #[must_use]
    pub fn take_tx_ipv4_frame(&mut self) -> Option<[u8; SNTP_IPV4_UDP_FRAME_BYTES]> {
        if !self.tx_pending {
            return None;
        }
        self.tx_pending = false;
        Some(self.tx_frame)
    }

    /// Validate and stage one inbound raw IPv4/UDP/SNTPv4 datagram from the isolated net driver.
    /// Fails closed (`Busy`) if an unread reply is already staged so duplicates cannot overwrite it.
    pub fn deliver_rx_ipv4_frame(&mut self, raw: &[u8]) -> Result<(), KernelErrorCode> {
        if !self.link_online {
            self.rx_frames_rejected = self.rx_frames_rejected.saturating_add(1);
            return Err(KernelErrorCode::Suspended);
        }
        if self.rx_pending {
            self.rx_frames_rejected = self.rx_frames_rejected.saturating_add(1);
            return Err(KernelErrorCode::Busy);
        }
        match SntpUdpFrame::extract_verified_sntp_payload(raw, &self.endpoint) {
            Ok(sntp) => {
                self.rx_sntp = sntp;
                self.rx_pending = true;
                self.rx_frames_accepted = self.rx_frames_accepted.saturating_add(1);
                Ok(())
            }
            Err(e) => {
                self.rx_frames_rejected = self.rx_frames_rejected.saturating_add(1);
                Err(e)
            }
        }
    }
}

impl TimeSyncTransportPort for SntpIpv4Transport {
    fn is_link_online(&self) -> bool {
        self.link_online && self.endpoint.is_valid()
    }

    fn send_sntp_request(
        &mut self,
        frame: &[u8; SNTP_MINIMAL_PACKET_BYTES],
    ) -> Result<(), KernelErrorCode> {
        if !self.is_link_online() {
            return Err(KernelErrorCode::Suspended);
        }
        // Strictly enforce minimal 48 B client request with zero metadata leakage in bytes 1..40.
        if frame[0] != ((4 << 3) | 3) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut i = 1usize;
        while i < 40 {
            if frame[i] != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            i += 1;
        }
        let nonce = u64::from_be_bytes([
            frame[40], frame[41], frame[42], frame[43], frame[44], frame[45], frame[46], frame[47],
        ]);
        let ipv4_frame = SntpUdpFrame::encode_ipv4_udp_request(&self.endpoint, nonce)?;
        // Discard any stale unread reply from a prior timed-out/pre-sleep nonce before arming TX.
        self.rx_pending = false;
        self.tx_frame = ipv4_frame;
        self.tx_pending = true;
        self.tx_frames_emitted = self.tx_frames_emitted.saturating_add(1);
        Ok(())
    }

    fn poll_sntp_reply(
        &mut self,
        out: &mut [u8; SNTP_MINIMAL_PACKET_BYTES],
    ) -> Result<bool, KernelErrorCode> {
        if !self.rx_pending {
            return Ok(false);
        }
        self.rx_pending = false;
        *out = self.rx_sntp;
        Ok(true)
    }
}
