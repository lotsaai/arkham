//! Destination policy and the byte-exact service ABI.

use core::num::{NonZeroU16, NonZeroU64};

pub(super) const VERSION: u32 = 2;
pub(super) const DEVICE_TYPE: u32 = 0xA120;
pub(super) const CONFIGURE: u32 = 0xA120_A000;
pub(super) const REGISTER: u32 = 0xA120_A004;
pub(super) const PROJECT: u32 = 0xA120_A008;
pub(super) const PROJECT_DISCARD: u32 = 0xA120_A00C;
pub(super) const QUIC_PORT: u16 = 443;
const DNS_PORT: u16 = 53;
const MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
const NAT64: [u8; 12] = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Ports {
  v4: NonZeroU16,
  v6: NonZeroU16,
}

impl Ports {
  pub(super) fn parse(bytes: [u8; 16]) -> Option<Self> {
    let [a, b, c, d, e, f, g, h, tail @ ..] = bytes;
    if u32::from_le_bytes([a, b, c, d]) != VERSION || tail != [0; 8] {
      return None;
    }
    Some(Self {
      v4: NonZeroU16::new(u16::from_le_bytes([e, f]))?,
      v6: NonZeroU16::new(u16::from_le_bytes([g, h]))?,
    })
  }

  pub(super) fn loopback(self, address: Address) -> Endpoint {
    let (address, port) = match address {
      Address::V4(_) => (Address::V4([127, 0, 0, 1]), self.v4),
      Address::V6(ip) if ip.starts_with(&MAPPED) => (Address::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]), self.v4),
      Address::V6(_) => (Address::V6(1u128.to_be_bytes()), self.v6),
    };
    Endpoint { address, port: port.get() }
  }
}

pub(super) struct Registration {
  pub(super) handle: u64,
  pub(super) tag: NonZeroU64,
}

impl Registration {
  pub(super) fn parse(bytes: [u8; 24]) -> Option<Self> {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q, r, s, t, u, v, w, x] = bytes;
    if u32::from_le_bytes([a, b, c, d]) != VERSION || [e, f, g, h] != [0; 4] {
      return None;
    }
    let handle = u64::from_le_bytes([i, j, k, l, m, n, o, p]);
    // Reject pseudo-handles and kernel handles; only a real user handle is accepted.
    if handle == 0 || handle > i64::MAX as u64 {
      return None;
    }
    Some(Self {
      handle,
      tag: NonZeroU64::new(u64::from_le_bytes([q, r, s, t, u, v, w, x]))?,
    })
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Address {
  V4([u8; 4]),
  V6([u8; 16]),
}

fn public_v4([a, b, c, _]: [u8; 4]) -> bool {
  !matches!(
    (a, b, c),
    (0 | 10 | 127 | 224..=255, _, _)
      | (100, 64..=127, _)
      | (169, 254, _)
      | (172, 16..=31, _)
      | (192, 168, _)
      | (192, 0, 0 | 2)
      | (198, 18 | 19, _)
      | (198, 51, 100)
      | (203, 0, 113)
  )
}

impl Address {
  fn as_mapped_v4(self) -> Self {
    match self {
      Self::V6(ip @ [.., a, b, c, d]) if ip.starts_with(&MAPPED) => Self::V4([a, b, c, d]),
      address => address,
    }
  }

  pub(super) fn is_public(self) -> bool {
    match self {
      Self::V4(ip) => public_v4(ip),
      Self::V6(ip @ [a, b, c, d, e, f, .., i, j, k, l]) => {
        if ip.starts_with(&MAPPED) || ip.starts_with(&NAT64) {
          return public_v4([i, j, k, l]);
        }
        (a & 0xe0) == 0x20
          && !matches!(
            (a, b, c, d, e, f),
            (0x20, 1, 0x0d, 0xb8, _, _) | (0x20, 1, 0, 2, 0, 0) | (0x3f, 0xff, 0..=15, _, _, _)
          )
      }
    }
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Endpoint {
  pub(super) address: Address,
  pub(super) port: u16,
}

impl Endpoint {
  pub(super) fn matches(self, other: Self) -> bool {
    self.port == other.port && self.address.as_mapped_v4() == other.address.as_mapped_v4()
  }

  pub(super) fn capture_tcp(self) -> bool {
    self.port != 0 && self.port != DNS_PORT && self.address.is_public()
  }

  pub(super) fn context(self, tag: NonZeroU64) -> [u8; 32] {
    let (family, ip) = match self.address.as_mapped_v4() {
      Address::V4([a, b, c, d]) => (4, [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
      Address::V6(ip) => (6, ip),
    };
    let [p0, p1] = self.port.to_le_bytes();
    let [t0, t1, t2, t3, t4, t5, t6, t7] = tag.get().to_le_bytes();
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = ip;
    [
      b'A',
      b'K',
      b'H',
      b'M',
      VERSION as u8,
      family,
      p0,
      p1,
      t0,
      t1,
      t2,
      t3,
      t4,
      t5,
      t6,
      t7,
      a,
      b,
      c,
      d,
      e,
      f,
      g,
      h,
      i,
      j,
      k,
      l,
      m,
      n,
      o,
      p,
    ]
  }
}
