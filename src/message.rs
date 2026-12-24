#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Type {
    Confirmable = 0,
    NonConfirmable = 1,
    Acknowledgement = 2,
    Reset = 3,
}

impl Type {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Type::Confirmable),
            1 => Some(Type::NonConfirmable),
            2 => Some(Type::Acknowledgement),
            3 => Some(Type::Reset),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Code {
    pub class: u8,  // 3 bits (0..7)
    pub detail: u8, // 5 bits (0..31)
}

impl Code {
    pub const EMPTY: Self = Code {
        class: 0,
        detail: 0,
    };
    pub const GET: Self = Code {
        class: 0,
        detail: 1,
    };
    pub const POST: Self = Code {
        class: 0,
        detail: 2,
    };
    pub const PUT: Self = Code {
        class: 0,
        detail: 3,
    };
    pub const DELETE: Self = Code {
        class: 0,
        detail: 4,
    };
    // RFC 8132
    pub const FETCH: Self = Code {
        class: 0,
        detail: 5,
    };
    pub const PATCH: Self = Code {
        class: 0,
        detail: 6,
    };
    pub const IPATCH: Self = Code {
        class: 0,
        detail: 7,
    };

    // 2.xx Success
    pub const CREATED: Self = Code {
        class: 2,
        detail: 1,
    };
    pub const DELETED: Self = Code {
        class: 2,
        detail: 2,
    };
    pub const VALID: Self = Code {
        class: 2,
        detail: 3,
    };
    pub const CHANGED: Self = Code {
        class: 2,
        detail: 4,
    };
    pub const CONTENT: Self = Code {
        class: 2,
        detail: 5,
    };
    /// RFC 7959
    pub const CONTINUE: Self = Code {
        class: 2,
        detail: 31,
    };

    // 4.xx Client Error
    pub const BAD_REQUEST: Self = Code {
        class: 4,
        detail: 0,
    };
    pub const UNAUTHORIZED: Self = Code {
        class: 4,
        detail: 1,
    };
    pub const BAD_OPTION: Self = Code {
        class: 4,
        detail: 2,
    };
    pub const FORBIDDEN: Self = Code {
        class: 4,
        detail: 3,
    };
    pub const NOT_FOUND: Self = Code {
        class: 4,
        detail: 4,
    };
    pub const METHOD_NOT_ALLOWED: Self = Code {
        class: 4,
        detail: 5,
    };
    pub const NOT_ACCEPTABLE: Self = Code {
        class: 4,
        detail: 6,
    };
    /// RFC 7959
    pub const REQUEST_ENTITY_INCOMPLETE: Self = Code {
        class: 4,
        detail: 8,
    };
    /// RFC 8132
    pub const CONFLICT: Self = Code {
        class: 4,
        detail: 9,
    };
    pub const PRECONDITION_FAILED: Self = Code {
        class: 4,
        detail: 12,
    };
    pub const REQUEST_ENTITY_TOO_LARGE: Self = Code {
        class: 4,
        detail: 13,
    };
    pub const UNSUPPORTED_CONTENT_FORMAT: Self = Code {
        class: 4,
        detail: 15,
    };
    /// RFC 8132
    pub const UNPROCESSABLE_ENTITY: Self = Code {
        class: 4,
        detail: 22,
    };
    /// RFC 8516
    pub const TOO_MANY_REQUESTS: Self = Code {
        class: 4,
        detail: 29,
    };

    // 5.xx Server Error
    pub const INTERNAL_SERVER_ERROR: Self = Code {
        class: 5,
        detail: 0,
    };
    pub const NOT_IMPLEMENTED: Self = Code {
        class: 5,
        detail: 1,
    };
    pub const BAD_GATEWAY: Self = Code {
        class: 5,
        detail: 2,
    };
    pub const SERVICE_UNAVAILABLE: Self = Code {
        class: 5,
        detail: 3,
    };
    pub const GATEWAY_TIMEOUT: Self = Code {
        class: 5,
        detail: 4,
    };
    pub const PROXYING_NOT_SUPPORTED: Self = Code {
        class: 5,
        detail: 5,
    };

    // 7.xx Signaling, only on TCP and WebSockets (RFC 8323)
    pub const CSM: Self = Code {
        class: 7,
        detail: 1,
    };
    pub const PING: Self = Code {
        class: 7,
        detail: 2,
    };
    pub const PONG: Self = Code {
        class: 7,
        detail: 3,
    };
    pub const RELEASE: Self = Code {
        class: 7,
        detail: 4,
    };
    pub const ABORT: Self = Code {
        class: 7,
        detail: 5,
    };

    /// Builds a code such as 2.05. Returns `None` if a part is out of range.
    pub const fn new(class: u8, detail: u8) -> Option<Self> {
        if class < 8 && detail < 32 {
            Some(Self { class, detail })
        } else {
            None
        }
    }

    pub fn to_u8(self) -> u8 {
        ((self.class & 0x07) << 5) | (self.detail & 0x1F)
    }

    pub fn from_u8(val: u8) -> Self {
        Self {
            class: (val >> 5) & 0x07,
            detail: val & 0x1F,
        }
    }

    pub fn is_request(&self) -> bool {
        self.class == 0 && self.detail != 0
    }

    pub fn is_response(&self) -> bool {
        matches!(self.class, 2 | 4 | 5)
    }

    /// Class 7, used only on reliable transports (RFC 8323).
    pub fn is_signaling(&self) -> bool {
        self.class == 7
    }

    pub fn is_empty(&self) -> bool {
        self.class == 0 && self.detail == 0
    }
}

impl core::fmt::Display for Code {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{:02}", self.class, self.detail)
    }
}
