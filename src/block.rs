//! Block-wise transfer option values (RFC 7959).

use crate::error::{CoapError, ParseResult};
use crate::option::{decode_uint, encode_uint};

/// Value of a Block1 or Block2 option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockValue {
    num: u32,
    more: bool,
    szx: u8,
}

impl BlockValue {
    /// Largest block number (20 bits).
    pub const MAX_NUM: u32 = 0x000f_ffff;

    /// Block number 0 without more blocks.
    #[cfg(feature = "alloc")]
    pub(crate) const LAST: Self = Self {
        num: 0,
        more: false,
        szx: 0,
    };

    /// `szx` 0 to 6 means a block size of 16 to 1024 bytes.
    pub fn new(num: u32, more: bool, szx: u8) -> ParseResult<Self> {
        if num > Self::MAX_NUM || szx > 6 {
            return Err(CoapError::InvalidBlock);
        }
        Ok(Self { num, more, szx })
    }

    pub fn decode(value: &[u8]) -> ParseResult<Self> {
        if value.len() > 3 {
            return Err(CoapError::InvalidBlock);
        }
        let n = decode_uint(value).ok_or(CoapError::InvalidBlock)?;
        Self::new(n >> 4, n & 8 != 0, (n & 7) as u8)
    }

    pub fn encode(self, buf: &mut [u8; 4]) -> &[u8] {
        encode_uint(
            self.num << 4 | u32::from(self.more) << 3 | u32::from(self.szx),
            buf,
        )
    }

    pub fn num(self) -> u32 {
        self.num
    }

    /// More blocks follow.
    pub fn more(self) -> bool {
        self.more
    }

    pub fn szx(self) -> u8 {
        self.szx
    }

    /// Block size in bytes.
    pub fn size(self) -> usize {
        16 << self.szx
    }

    /// Position of this block in the full body.
    pub fn offset(self) -> usize {
        self.num as usize * self.size()
    }
}
