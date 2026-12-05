use bytes::{buf::Take, Buf, BufMut, Bytes};
use std::{
    convert::TryInto,
    fmt::{self, Debug},
};
#[cfg(feature = "tracing")]
use tracing::trace;

use crate::webtransport::SessionId;

use super::{
    coding::{Decode, Encode},
    push::{InvalidPushId, PushId},
    stream::InvalidStreamId,
    varint::{BufExt, BufMutExt, UnexpectedEnd, VarInt},
};

#[derive(Debug, PartialEq)]
pub enum FrameError {
    Malformed,
    UnsupportedFrame(u64), // Known frames that should generate an error
    InvalidFrameValue,
    Incomplete(usize),
    Settings(SettingsError),
    InvalidStreamId(InvalidStreamId),
    InvalidPushId(InvalidPushId),
    /// A buffered frame declared a payload larger than the configured ceiling.
    ///
    /// Returned from the declared length alone, before any of the payload is
    /// accumulated — which is the whole point. Every other error here can be
    /// reached only once the frame is in memory.
    TooLarge {
        ty: FrameType,
        len: u64,
        limit: u64,
    },
    /// An unknown frame type, reported *before* its payload has been read so
    /// the caller can discard it as it arrives.
    ///
    /// RFC 9114 requires unknown frames to be ignored; accumulating one in
    /// full in order to ignore it satisfies the letter and not the substance.
    SkipUnknown {
        ty: u64,
        len: u64,
    },
}

impl std::error::Error for FrameError {}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Malformed => write!(f, "frame is malformed"),
            FrameError::UnsupportedFrame(c) => write!(f, "frame 0x{:x} is not allowed h3", c),
            FrameError::InvalidFrameValue => write!(f, "frame value is invalid"),
            FrameError::Incomplete(x) => write!(f, "internal error: frame incomplete {}", x),
            FrameError::Settings(x) => write!(f, "invalid settings: {}", x),
            FrameError::InvalidStreamId(x) => write!(f, "{}", x),
            FrameError::InvalidPushId(x) => write!(f, "{}", x),
            FrameError::TooLarge { ty, len, limit } => write!(
                f,
                "frame 0x{:x} declared {} bytes, over the {} byte ceiling",
                ty.0, len, limit
            ),
            FrameError::SkipUnknown { ty, len } => {
                write!(f, "frame 0x{:x} ignored, {} bytes skipped", ty, len)
            }
        }
    }
}

pub enum Frame<B> {
    Data(B),
    Headers(Bytes),
    CancelPush(PushId),
    Settings(Settings),
    PushPromise(PushPromise),
    Goaway(VarInt),
    MaxPushId(PushId),
    /// Describes the header for a webtransport stream.
    ///
    /// The payload is sent streaming until the stream is closed
    ///
    /// Unwrap the framed streamer and read the inner stream until the end.
    ///
    /// Conversely, when sending, send this frame and unwrap the stream
    WebTransportStream(SessionId),
    Grease,
}

/// Represents the available data len for a `Data` frame on a RecvStream
///
/// Decoding received frames does not handle `Data` frames payload. Instead, receiving it
/// and passing it to the user is left under the responsibility of `RequestStream`s.
///
/// The length is kept as the `u64` it was declared as: a QUIC varint reaches
/// 2^62 - 1, which `usize` cannot hold on a 32-bit target.
pub struct PayloadLen(pub u64);

impl From<u64> for PayloadLen {
    fn from(len: u64) -> Self {
        PayloadLen(len)
    }
}

impl Frame<PayloadLen> {
    pub const MAX_ENCODED_SIZE: usize = VarInt::MAX_SIZE * 7;

    /// Decodes a Frame from the stream according to <https://www.rfc-editor.org/rfc/rfc9114#section-7.1>
    ///
    /// `max_buffered` bounds the declared payload length of a frame this
    /// function has to hold in memory to parse. It is checked against the
    /// length field, before the caller is ever told to accumulate — which is
    /// the difference that matters. Previously the completeness check came
    /// first, so a peer declaring a large `HEADERS` had its payload buffered in
    /// full before `max_field_section_size` could reject it, and a peer
    /// declaring a large *unknown* frame had it buffered in full before it
    /// could be ignored. Neither was bounded by flow control: the caller
    /// consumes each chunk as it arrives, which is what releases the credit for
    /// the next one.
    ///
    /// `DATA` is unaffected. Its payload is never held here — the frame carries
    /// only a length and the body is streamed — so the ceiling does not apply
    /// to it and request bodies keep whatever bound their reader already has.
    pub fn decode<T: Buf>(buf: &mut T, max_buffered: u64) -> Result<Self, FrameError> {
        let remaining = buf.remaining();
        let ty = FrameType::decode(buf).map_err(|_| FrameError::Incomplete(remaining + 1))?;

        // Webtransport streams need special handling as they have no length.
        //
        // See: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-4.2
        if ty == FrameType::WEBTRANSPORT_BI_STREAM {
            #[cfg(feature = "tracing")]
            tracing::trace!("webtransport frame");

            return Ok(Frame::WebTransportStream(SessionId::decode(buf)?));
        }

        let len = buf
            .get_var()
            .map_err(|_| FrameError::Incomplete(remaining + 1))?;

        if ty == FrameType::DATA {
            return Ok(Frame::Data(len.into()));
        }

        // Everything below is decided from the type and the declared length
        // alone, before anything asks the caller to hold a payload.

        // A reserved HTTP/2 type is a connection error whatever it carries, so
        // reading what it carries is pure cost.
        if ty.is_reserved() {
            return Err(FrameError::UnsupportedFrame(ty.0));
        }

        // The parser for this type, chosen before anything is buffered: a type
        // without one is unknown, to be ignored, and ignoring it must not mean
        // storing it. This table is the one list of what gets buffered.
        let parse: fn(&mut Take<&mut T>, usize) -> Result<Self, FrameError> = match ty {
            FrameType::HEADERS => |p, len| Ok(Frame::Headers(p.copy_to_bytes(len))),
            FrameType::SETTINGS => |p, _| Ok(Frame::Settings(Settings::decode(p)?)),
            FrameType::CANCEL_PUSH => |p, _| Ok(Frame::CancelPush(p.get_var()?.try_into()?)),
            FrameType::PUSH_PROMISE => |p, _| Ok(Frame::PushPromise(PushPromise::decode(p)?)),
            FrameType::GOAWAY => |p, _| Ok(Frame::Goaway(VarInt::decode(p)?)),
            FrameType::MAX_PUSH_ID => |p, _| Ok(Frame::MaxPushId(p.get_var()?.try_into()?)),
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8
            //# Endpoints MUST
            //# NOT consider these frames to have any meaning upon receipt.
            _ => return Err(FrameError::SkipUnknown { ty: ty.0, len }),
        };

        // The ceiling is also capped at what this target can address: on a
        // 32-bit target a declared length past `usize::MAX` cannot be held
        // whatever `max_buffered` allows, and a cast would truncate it.
        let len = match usize::try_from(len) {
            Ok(len_usize) if len <= max_buffered => len_usize,
            _ => {
                return Err(FrameError::TooLarge {
                    ty,
                    len,
                    limit: max_buffered.min(usize::MAX as u64),
                })
            }
        };

        if buf.remaining() < len {
            return Err(FrameError::Incomplete(len.saturating_add(2)));
        }

        let mut payload = buf.take(len);

        #[cfg(feature = "tracing")]
        trace!("frame ty: {:?}", ty);

        let frame = parse(&mut payload, len);

        if let Ok(_frame) = &frame {
            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.1
            //# A frame payload that contains additional bytes
            //# after the identified fields or a frame payload that terminates before
            //# the end of the identified fields MUST be treated as a connection
            //# error of type H3_FRAME_ERROR.
            if payload.has_remaining() {
                return Err(FrameError::Malformed);
            }

            #[cfg(feature = "tracing")]
            trace!(
                "got frame {:?}, len: {}, remaining: {}",
                _frame,
                len,
                buf.remaining()
            );
        }
        frame
    }
}

impl<B> Encode for Frame<B>
where
    B: Buf,
{
    fn encode<T: BufMut>(&self, buf: &mut T) {
        match self {
            Frame::Data(b) => {
                FrameType::DATA.encode(buf);
                buf.write_var(b.remaining() as u64);
            }
            Frame::Headers(f) => {
                FrameType::HEADERS.encode(buf);
                buf.write_var(f.len() as u64);
            }
            Frame::Settings(f) => f.encode(buf),
            Frame::PushPromise(f) => f.encode(buf),
            Frame::CancelPush(id) => simple_frame_encode(FrameType::CANCEL_PUSH, (*id).into(), buf),
            Frame::Goaway(id) => simple_frame_encode(FrameType::GOAWAY, *id, buf),
            Frame::MaxPushId(id) => simple_frame_encode(FrameType::MAX_PUSH_ID, (*id).into(), buf),
            Frame::Grease => {
                FrameType::grease().encode(buf);
                buf.write_var(6);
                buf.put_slice(b"grease");
            }
            Frame::WebTransportStream(id) => {
                FrameType::WEBTRANSPORT_BI_STREAM.encode(buf);
                id.encode(buf);
                // rest of the data is sent streaming
            }
        }
    }
}

impl<B> Frame<B>
where
    B: Buf,
{
    pub fn payload(&self) -> Option<&dyn Buf> {
        match self {
            Frame::Data(f) => Some(f),
            Frame::Headers(f) => Some(f),
            Frame::PushPromise(f) => Some(&f.encoded),
            _ => None,
        }
    }

    pub fn payload_mut(&mut self) -> Option<&mut dyn Buf> {
        match self {
            Frame::Data(f) => Some(f),
            Frame::Headers(f) => Some(f),
            Frame::PushPromise(f) => Some(&mut f.encoded),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn encode_with_payload<T: BufMut>(&mut self, buf: &mut T) {
        self.encode(buf);
        match self {
            Frame::Data(b) => {
                while b.has_remaining() {
                    let pos = {
                        let chunk = b.chunk();
                        buf.put_slice(chunk);
                        chunk.len()
                    };
                    b.advance(pos)
                }
            }
            Frame::Headers(b) => buf.put_slice(b),
            _ => (),
        }
    }
}

impl fmt::Debug for Frame<PayloadLen> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Frame::Data(len) => write!(f, "Data: {} bytes", len.0),
            Frame::Headers(frame) => write!(f, "Headers({} entries)", frame.len()),
            Frame::Settings(_) => write!(f, "Settings"),
            Frame::CancelPush(id) => write!(f, "CancelPush({})", id),
            Frame::PushPromise(frame) => write!(f, "PushPromise({})", frame.id),
            Frame::Goaway(id) => write!(f, "GoAway({})", id),
            Frame::MaxPushId(id) => write!(f, "MaxPushId({})", id),
            Frame::Grease => write!(f, "Grease()"),
            Frame::WebTransportStream(session) => write!(f, "WebTransportStream({:?})", session),
        }
    }
}

impl<B> fmt::Debug for Frame<B>
where
    B: Buf,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Frame::Data(data) => write!(f, "Data: {} bytes", data.remaining()),
            Frame::Headers(frame) => write!(f, "Headers({} entries)", frame.len()),
            Frame::Settings(_) => write!(f, "Settings"),
            Frame::CancelPush(id) => write!(f, "CancelPush({})", id),
            Frame::PushPromise(frame) => write!(f, "PushPromise({})", frame.id),
            Frame::Goaway(id) => write!(f, "GoAway({})", id),
            Frame::MaxPushId(id) => write!(f, "MaxPushId({})", id),
            Frame::Grease => write!(f, "Grease()"),
            Frame::WebTransportStream(_) => write!(f, "WebTransportStream()"),
        }
    }
}

/// Compare two frames ignoring data
///
/// Only useful for `encode() -> Frame<Buf>` then `decode() -> Frame<PayloadLen>` unit tests.
#[cfg(test)]
impl<T, U> PartialEq<Frame<T>> for Frame<U> {
    fn eq(&self, other: &Frame<T>) -> bool {
        match self {
            Frame::Data(_) => matches!(other, Frame::Data(_)),
            Frame::Settings(x) => matches!(other, Frame::Settings(y) if x == y),
            Frame::Headers(x) => matches!(other, Frame::Headers(y) if x == y),
            Frame::CancelPush(x) => matches!(other, Frame::CancelPush(y) if x == y),
            Frame::PushPromise(x) => matches!(other, Frame::PushPromise(y) if x == y),
            Frame::Goaway(x) => matches!(other, Frame::Goaway(y) if x == y),
            Frame::MaxPushId(x) => matches!(other, Frame::MaxPushId(y) if x == y),
            Frame::Grease => matches!(other, Frame::Grease),
            Frame::WebTransportStream(x) => {
                matches!(other, Frame::WebTransportStream(y) if x == y)
            }
        }
    }
}

#[cfg(test)]
impl Frame<Bytes> {
    pub fn headers<T: Into<Bytes>>(block: T) -> Self {
        Frame::Headers(block.into())
    }
}

macro_rules! frame_types {
    {$($name:ident = $val:expr,)*} => {
        impl FrameType {
            $(pub const $name: FrameType = FrameType($val);)*
        }
    }
}

frame_types! {
    DATA = 0x0,
    HEADERS = 0x1,
    H2_PRIORITY = 0x2,
    CANCEL_PUSH = 0x3,
    SETTINGS = 0x4,
    PUSH_PROMISE = 0x5,
    H2_PING = 0x6,
    GOAWAY = 0x7,
    H2_WINDOW_UPDATE = 0x8,
    H2_CONTINUATION = 0x9,
    MAX_PUSH_ID = 0xD,
    // Reserved frame types
    WEBTRANSPORT_BI_STREAM = 0x41,
}

impl FrameType {
    /// returns a FrameType type with random number of the 0x1f * N + 0x21
    /// format within the range of the Varint implementation
    pub fn grease() -> Self {
        FrameType(fastrand::u64(0..0x210842108421083) * 0x1f + 0x21)
    }

    /// The HTTP/2 types RFC 9114 §7.2.8 requires be treated as a connection
    /// error of type `H3_FRAME_UNEXPECTED`.
    ///
    /// Decided by the type, so the payload is never worth reading.
    fn is_reserved(self) -> bool {
        matches!(
            self,
            FrameType::H2_PRIORITY
                | FrameType::H2_PING
                | FrameType::H2_WINDOW_UPDATE
                | FrameType::H2_CONTINUATION
        )
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FrameType(u64);

impl FrameType {
    fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd> {
        Ok(FrameType(buf.get_var()?))
    }
    pub fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.0);
    }

    #[cfg(test)]
    pub(crate) const RESERVED: FrameType = FrameType(0x1f * 1337 + 0x21);
}

pub(crate) trait FrameHeader {
    fn len(&self) -> usize;
    const TYPE: FrameType;
    fn encode_header<T: BufMut>(&self, buf: &mut T) {
        Self::TYPE.encode(buf);
        buf.write_var(self.len() as u64);
    }
}

#[derive(Debug, PartialEq)]
pub struct PushPromise {
    id: u64,
    encoded: Bytes,
}

impl FrameHeader for PushPromise {
    const TYPE: FrameType = FrameType::PUSH_PROMISE;

    fn encode_header<T: BufMut>(&self, buf: &mut T) {
        Self::TYPE.encode(buf);
        buf.write_var(self.len() as u64);
        buf.write_var(self.id);
    }

    fn len(&self) -> usize {
        VarInt::from_u64(self.id)
            .expect("PushPromise id varint overflow")
            .size()
            + self.encoded.as_ref().len()
    }
}

impl PushPromise {
    fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd> {
        Ok(PushPromise {
            id: buf.get_var()?,
            encoded: buf.copy_to_bytes(buf.remaining()),
        })
    }
    fn encode<B: BufMut>(&self, buf: &mut B) {
        self.encode_header(buf);
        buf.put(self.encoded.clone());
    }
}

fn simple_frame_encode<B: BufMut>(ty: FrameType, id: VarInt, buf: &mut B) {
    ty.encode(buf);
    buf.write_var(id.size() as u64);
    id.encode(buf);
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Hash)]
pub struct SettingId(pub u64);

impl SettingId {
    /// returns a SettingId type with random number of the 0x1f * N + 0x21
    /// format within the range of the Varint implementation
    pub fn grease() -> Self {
        SettingId(fastrand::u64(0..0x210842108421083) * 0x1f + 0x21)
    }

    fn is_supported(self) -> bool {
        matches!(
            self,
            SettingId::MAX_HEADER_LIST_SIZE
                | SettingId::QPACK_MAX_TABLE_CAPACITY
                | SettingId::QPACK_MAX_BLOCKED_STREAMS
                | SettingId::ENABLE_CONNECT_PROTOCOL
                | SettingId::ENABLE_WEBTRANSPORT
                | SettingId::WEBTRANSPORT_MAX_SESSIONS
                | SettingId::WEBTRANSPORT_MAX_SESSIONS_DRAFT07
                | SettingId::WT_MAX_SESSIONS
                | SettingId::WT_ENABLED
                | SettingId::H3_DATAGRAM,
        )
    }

    /// Returns if a Settings Identifier is forbidden
    fn is_forbidden(&self) -> bool {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
        //# Setting identifiers that were defined in [HTTP/2] where there is no
        //# corresponding HTTP/3 setting have also been reserved
        //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
        //# their receipt MUST be treated as a connection error of type
        //# H3_SETTINGS_ERROR.
        matches!(
            self,
            SettingId(0x00) | SettingId(0x02) | SettingId(0x03) | SettingId(0x04) | SettingId(0x05)
        )
    }

    fn decode<B: Buf>(buf: &mut B) -> Result<Self, UnexpectedEnd> {
        Ok(SettingId(buf.get_var()?))
    }

    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.0);
    }
}

macro_rules! setting_identifiers {
    {$($name:ident = $val:expr,)*} => {
        impl SettingId {
            $(pub const $name: SettingId = SettingId($val);)*
        }
    }
}

setting_identifiers! {
    QPACK_MAX_TABLE_CAPACITY = 0x1,
    QPACK_MAX_BLOCKED_STREAMS = 0x7,
    MAX_HEADER_LIST_SIZE = 0x6,
    // https://datatracker.ietf.org/doc/html/rfc9220#section-5
    ENABLE_CONNECT_PROTOCOL = 0x8,
    // https://datatracker.ietf.org/doc/html/rfc9297#name-http-3-setting
    H3_DATAGRAM = 0x33,
    // https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-8.2
    ENABLE_WEBTRANSPORT = 0x2B603742,
    // https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-8.2
    H3_SETTING_ENABLE_DATAGRAM_CHROME_SPECIFIC= 0xFFD277,

    // Drafts 04 to 06
    WEBTRANSPORT_MAX_SESSIONS = 0x2b603743,
    // https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-07#section-8.2
    WEBTRANSPORT_MAX_SESSIONS_DRAFT07 = 0xc671706a,
    // https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-13#section-9.2
    WT_MAX_SESSIONS = 0x14e9cd29,
    // https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-15#section-9.2
    WT_ENABLED = 0x2c7cf000,
}

/// Upper bound on the entries of a SETTINGS frame, sent or received.
///
/// Received settings only store identifiers that are supported (and each at most once), so this
/// must be at least the number of supported identifiers or a peer sending all of them would be
/// rejected. Sent settings also include one grease setting.
const SETTINGS_LEN: usize = 16;

// The entries are on the heap so that a SETTINGS frame, which is rare, does not grow the size of
// every `Frame`.
#[derive(Debug, PartialEq, Default)]
pub struct Settings {
    entries: Vec<(SettingId, u64)>,
}

impl FrameHeader for Settings {
    const TYPE: FrameType = FrameType::SETTINGS;
    fn len(&self) -> usize {
        self.entries.iter().fold(0, |len, (id, val)| {
            len + VarInt::from_u64(id.0).unwrap().size() + VarInt::from_u64(*val).unwrap().size()
        })
    }
}

impl Settings {
    pub const MAX_ENCODED_SIZE: usize = SETTINGS_LEN * 2 * VarInt::MAX_SIZE;
    /// Including the frame type and length
    pub const MAX_FRAME_ENCODED_SIZE: usize = Self::MAX_ENCODED_SIZE + 2 * VarInt::MAX_SIZE;

    pub fn insert(&mut self, id: SettingId, value: u64) -> Result<(), SettingsError> {
        if self.entries.len() >= SETTINGS_LEN {
            return Err(SettingsError::Exceeded);
        }

        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4
        //# The same setting identifier MUST NOT occur more than once in the
        //# SETTINGS frame.
        if self.entries.iter().any(|(i, _)| *i == id) {
            return Err(SettingsError::Repeated(id));
        }

        self.entries.push((id, value));
        Ok(())
    }

    pub fn get(&self, id: SettingId) -> Option<u64> {
        for (entry_id, value) in self.entries.iter() {
            if id == *entry_id {
                return Some(*value);
            }
        }
        None
    }

    pub(crate) fn encode<T: BufMut>(&self, buf: &mut T) {
        self.encode_header(buf);
        for (id, val) in self.entries.iter() {
            id.encode(buf);
            buf.write_var(*val);
        }
    }

    pub(super) fn decode<T: Buf>(buf: &mut T) -> Result<Settings, SettingsError> {
        let mut settings = Settings::default();
        while buf.has_remaining() {
            if buf.remaining() < 2 {
                // remains less than 2 * minimum-size varint
                return Err(SettingsError::Malformed);
            }

            let identifier = SettingId::decode(buf).map_err(|_| SettingsError::Malformed)?;
            let value = buf.get_var().map_err(|_| SettingsError::Malformed)?;

            if identifier.is_forbidden() {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
                //# Setting identifiers that were defined in [HTTP/2] where there is no
                //# corresponding HTTP/3 setting have also been reserved
                //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
                //# their receipt MUST be treated as a connection error of type
                //# H3_SETTINGS_ERROR.
                return Err(SettingsError::InvalidSettingId(identifier.0));
            }

            if identifier.is_supported() {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
                //# Setting identifiers that were defined in [HTTP/2] where there is no
                //# corresponding HTTP/3 setting have also been reserved
                //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
                //# their receipt MUST be treated as a connection error of type
                //# H3_SETTINGS_ERROR.
                settings.insert(identifier, value)?;
            } else {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.1
                //# Endpoints MUST NOT consider such settings to have
                //# any meaning upon receipt.
                #[cfg(feature = "tracing")]
                tracing::debug!("Unsupported setting: {:#x?}", identifier);
            }
        }
        Ok(settings)
    }
}

#[derive(Debug, PartialEq)]
pub enum SettingsError {
    Exceeded,
    Malformed,
    Repeated(SettingId),
    InvalidSettingId(u64),
    InvalidSettingValue(SettingId, u64),
}

impl std::error::Error for SettingsError {}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::Exceeded => write!(
                f,
                "max settings number exceeded, check for duplicate entries"
            ),
            SettingsError::Malformed => write!(f, "malformed settings frame"),
            SettingsError::Repeated(id) => write!(f, "got setting 0x{:x} twice", id.0),
            SettingsError::InvalidSettingId(id) => write!(f, "setting id 0x{:x} is invalid", id),
            SettingsError::InvalidSettingValue(id, val) => {
                write!(f, "setting 0x{:x} has invalid value {}", id.0, val)
            }
        }
    }
}

impl From<SettingsError> for FrameError {
    fn from(e: SettingsError) -> Self {
        Self::Settings(e)
    }
}

impl From<UnexpectedEnd> for FrameError {
    fn from(e: UnexpectedEnd) -> Self {
        FrameError::Incomplete(e.0)
    }
}

impl From<InvalidStreamId> for FrameError {
    fn from(e: InvalidStreamId) -> Self {
        FrameError::InvalidStreamId(e)
    }
}

impl From<InvalidPushId> for FrameError {
    fn from(e: InvalidPushId) -> Self {
        FrameError::InvalidPushId(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use std::io::Cursor;

    /// An unknown type is now reported from its header, with the payload left
    /// for the caller to discard as it arrives.
    ///
    /// It used to be reported as `UnknownFrame` *after* the whole payload had
    /// been buffered, which is how ignoring an unknown frame came to cost its
    /// full declared length in memory. `FrameDecoder` does the skipping, and
    /// `frame::tests` covers reading the frame that follows.
    #[test]
    fn unknown_frame_type() {
        let mut buf = Cursor::new(&[22, 4, 0, 255, 128, 0, 3, 1, 2]);
        assert_matches!(
            Frame::decode(&mut buf, u64::MAX),
            Err(FrameError::SkipUnknown { ty: 22, len: 4 })
        );
    }

    /// The ceiling is applied to the declared length, with no payload present.
    ///
    /// The buffer holds a two-byte header and nothing else, so a decoder that
    /// checked completeness first would answer `Incomplete` and wait — which is
    /// precisely the accumulation this exists to prevent.
    #[test]
    fn oversized_buffered_frame_is_refused_from_its_length_alone() {
        // HEADERS, declared length 63, no payload. 63 is the largest value a
        // single-byte QUIC varint holds, which keeps the fixture two bytes.
        let mut buf = Cursor::new(&[1, 63]);
        assert_matches!(
            Frame::decode(&mut buf, 62),
            Err(FrameError::TooLarge {
                ty: FrameType::HEADERS,
                len: 63,
                limit: 62
            })
        );

        // Exactly at the ceiling is not over it: this must reach the ordinary
        // completeness path instead.
        let mut buf = Cursor::new(&[1, 63]);
        assert_matches!(Frame::decode(&mut buf, 63), Err(FrameError::Incomplete(_)));
    }

    /// A reserved HTTP/2 type is a connection error decided by the type, so its
    /// payload must never be waited for either.
    #[test]
    fn a_reserved_frame_is_refused_without_its_payload() {
        // H2_PING (0x6), declared length 63, no payload.
        let mut buf = Cursor::new(&[6, 63]);
        assert_matches!(
            Frame::decode(&mut buf, u64::MAX),
            Err(FrameError::UnsupportedFrame(6))
        );
    }

    /// DATA is untouched: it declares a length and streams its body, so the
    /// ceiling does not apply and request bodies keep their own bound.
    #[test]
    fn data_frames_are_not_subject_to_the_buffered_ceiling() {
        let mut buf = Cursor::new(&[0, 63]);
        assert_matches!(Frame::decode(&mut buf, 1), Ok(Frame::Data(PayloadLen(63))));
    }

    /// A DATA length is a QUIC varint, up to 2^62 - 1. It must reach the
    /// stream intact on every target, not as whatever survives `as usize`.
    #[test]
    fn data_length_past_u32_is_kept_exactly() {
        // DATA, 8-byte varint 0x1_0000_0000 (one past u32::MAX).
        let mut buf = Cursor::new(&[0, 0xc0, 0, 0, 0x01, 0, 0, 0, 0]);
        let len = match Frame::decode(&mut buf, 1) {
            Ok(Frame::Data(PayloadLen(len))) => u128::try_from(len).unwrap(),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        };
        assert_eq!(len, 0x1_0000_0000u128);
    }

    /// On a 32-bit target a buffered frame can declare more than `usize` can
    /// address. Under an unbounded ceiling that is still too large to hold,
    /// and must be refused rather than truncated by a cast.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn buffered_length_past_usize_is_too_large() {
        // HEADERS, 8-byte varint 0x1_0000_0000, no payload.
        let mut buf = Cursor::new(&[1, 0xc0, 0, 0, 0x01, 0, 0, 0, 0]);
        assert_matches!(
            Frame::decode(&mut buf, u64::MAX),
            Err(FrameError::TooLarge {
                ty: FrameType::HEADERS,
                len: 0x1_0000_0000,
                limit
            }) if limit == usize::MAX as u64
        );
    }

    /// A length that fits `usize` exactly still needs the two header bytes on
    /// top; the minimum to wait for saturates instead of overflowing.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn buffered_length_at_usize_max_waits_without_overflow() {
        // HEADERS, 8-byte varint 0xffff_ffff, no payload.
        let mut buf = Cursor::new(&[1, 0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_matches!(
            Frame::decode(&mut buf, u64::MAX),
            Err(FrameError::Incomplete(usize::MAX))
        );
    }

    #[test]
    fn single_integer_frames_reject_trailing_payload() {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.1
        //= type=test
        //# A frame payload that contains additional bytes
        //# after the identified fields or a frame payload that terminates before
        //# the end of the identified fields MUST be treated as a connection
        //# error of type H3_FRAME_ERROR.
        for ty in [
            FrameType::CANCEL_PUSH,
            FrameType::GOAWAY,
            FrameType::MAX_PUSH_ID,
        ] {
            let mut buf = Cursor::new([ty.0 as u8, 2, 0, 0]);
            assert_matches!(
                Frame::decode(&mut buf, u64::MAX),
                Err(FrameError::Malformed)
            );
        }
    }

    #[test]
    fn single_integer_frame_leaves_following_frame() {
        let mut buf = Cursor::new([7, 2, 0x40, 0, 13, 1, 5]);
        assert_matches!(
            Frame::decode(&mut buf, u64::MAX),
            Ok(Frame::Goaway(VarInt(0)))
        );
        assert_matches!(
            Frame::decode(&mut buf, u64::MAX),
            Ok(Frame::MaxPushId(PushId(5)))
        );
        assert!(!buf.has_remaining());
    }

    #[test]
    fn len_unexpected_end() {
        let mut buf = Cursor::new(&[0, 255]);
        let decoded = Frame::decode(&mut buf, u64::MAX);
        assert_matches!(decoded, Err(FrameError::Incomplete(3)));
    }

    #[test]
    fn type_unexpected_end() {
        let mut buf = Cursor::new(&[255]);
        let decoded = Frame::decode(&mut buf, u64::MAX);
        assert_matches!(decoded, Err(FrameError::Incomplete(2)));
    }

    #[test]
    fn buffer_too_short() {
        let mut buf = Cursor::new(&[4, 4, 0, 255, 128]);
        let decoded = Frame::decode(&mut buf, u64::MAX);
        assert_matches!(decoded, Err(FrameError::Incomplete(6)));
    }

    fn codec_frame_check(mut frame: Frame<Bytes>, wire: &[u8], check_frame: Frame<Bytes>) {
        let mut buf = Vec::new();
        frame.encode_with_payload(&mut buf);
        assert_eq!(&buf, &wire);

        let mut read = Cursor::new(&buf);
        let decoded = Frame::decode(&mut read, u64::MAX).unwrap();
        assert_eq!(check_frame, decoded);
    }

    fn settings(entries: &[(SettingId, u64)]) -> Settings {
        let mut settings = Settings::default();
        for (id, value) in entries {
            settings.insert(*id, *value).unwrap();
        }
        settings
    }

    #[test]
    fn settings_frame() {
        codec_frame_check(
            Frame::Settings(settings(&[
                (SettingId::MAX_HEADER_LIST_SIZE, 0xfad1),
                (SettingId::QPACK_MAX_TABLE_CAPACITY, 0xfad2),
                (SettingId::QPACK_MAX_BLOCKED_STREAMS, 0xfad3),
                (SettingId(95), 0),
            ])),
            &[
                4, 18, 6, 128, 0, 250, 209, 1, 128, 0, 250, 210, 7, 128, 0, 250, 211, 64, 95, 0,
            ],
            // check without the Grease setting because this is ignored
            Frame::Settings(settings(&[
                (SettingId::MAX_HEADER_LIST_SIZE, 0xfad1),
                (SettingId::QPACK_MAX_TABLE_CAPACITY, 0xfad2),
                (SettingId::QPACK_MAX_BLOCKED_STREAMS, 0xfad3),
            ])),
        );
    }

    #[test]
    fn settings_frame_with_every_supported_setting() {
        let supported = [
            SettingId::QPACK_MAX_TABLE_CAPACITY,
            SettingId::QPACK_MAX_BLOCKED_STREAMS,
            SettingId::MAX_HEADER_LIST_SIZE,
            SettingId::ENABLE_CONNECT_PROTOCOL,
            SettingId::H3_DATAGRAM,
            SettingId::ENABLE_WEBTRANSPORT,
            SettingId::WEBTRANSPORT_MAX_SESSIONS,
            SettingId::WEBTRANSPORT_MAX_SESSIONS_DRAFT07,
            SettingId::WT_MAX_SESSIONS,
            SettingId::WT_ENABLED,
        ];
        assert!(supported.iter().all(|id| id.is_supported()));

        // Every supported setting plus unsupported ones, as sent by e.g. Safari
        let mut buf = Vec::new();
        for id in supported {
            id.encode(&mut buf);
            buf.write_var(1);
        }
        for id in [0x2b61, 0x2b64, 0x2b65, 0xffd277, 0x21, 0x40] {
            SettingId(id).encode(&mut buf);
            buf.write_var(1);
        }

        let decoded = Settings::decode(&mut Cursor::new(&buf)).unwrap();
        for id in supported {
            assert_eq!(decoded.get(id), Some(1), "{id:?}");
        }
        assert_eq!(decoded.get(SettingId(0x2b61)), None);
    }

    #[test]
    fn settings_frame_emtpy() {
        codec_frame_check(
            Frame::Settings(Settings::default()),
            &[4, 0],
            Frame::Settings(Settings::default()),
        );
    }

    #[test]
    fn data_frame() {
        codec_frame_check(
            Frame::Data(Bytes::from("1234567")),
            &[0, 7, 49, 50, 51, 52, 53, 54, 55],
            Frame::Data(Bytes::from("1234567")),
        );
    }

    #[test]
    fn simple_frames() {
        codec_frame_check(
            Frame::CancelPush(PushId(2)),
            &[3, 1, 2],
            Frame::CancelPush(PushId(2)),
        );
        codec_frame_check(
            Frame::Goaway(VarInt(2)),
            &[7, 1, 2],
            Frame::Goaway(VarInt(2)),
        );
        codec_frame_check(
            Frame::MaxPushId(PushId(2)),
            &[13, 1, 2],
            Frame::MaxPushId(PushId(2)),
        );
    }

    #[test]
    fn headers_frames() {
        codec_frame_check(
            Frame::headers("TODO QPACK"),
            &[1, 10, 84, 79, 68, 79, 32, 81, 80, 65, 67, 75],
            Frame::headers("TODO QPACK"),
        );
        codec_frame_check(
            Frame::PushPromise(PushPromise {
                id: 134,
                encoded: Bytes::from("TODO QPACK"),
            }),
            &[5, 12, 64, 134, 84, 79, 68, 79, 32, 81, 80, 65, 67, 75],
            Frame::PushPromise(PushPromise {
                id: 134,
                encoded: Bytes::from("TODO QPACK"),
            }),
        );
    }

    #[test]
    fn reserved_frame() {
        let mut raw = vec![];
        VarInt::from_u32(0x21 + 2 * 0x1f).encode(&mut raw);
        raw.extend(&[6, 0, 255, 128, 0, 250, 218]);
        let mut buf = Cursor::new(&raw);
        let decoded = Frame::decode(&mut buf, u64::MAX);
        // Reported from the header now rather than after the payload has been
        // buffered: a GREASE type is unknown, and ignoring an unknown frame no
        // longer costs its declared length in memory.
        assert_matches!(decoded, Err(FrameError::SkipUnknown { ty: 95, len: 6 }));
    }
}
