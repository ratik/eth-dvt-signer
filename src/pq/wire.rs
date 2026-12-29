//! Messages of the leanXMSS p2p channel: a node reads a file of a ceremony from another node,
//! piece by piece, and a coordinator takes a keyholder through the steps of a signature
//! (`signing`). The sender is authenticated by p2p. Nothing here is secret: `cpk` and the public
//! file are public, a share and a keyholder's part of one are sealed to the node they are for, and
//! an opening is a part of a signature.

use super::{
    node::{File, PIECE},
    signing::{Answer, Step},
};
use crate::dkg::CeremonyId;
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, ReadExt as _, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Read `len` bytes of `file` from `offset` (`node::Source::read`).
    Request {
        /// Chosen by the requester; the response repeats it.
        id: u64,
        ceremony: CeremonyId,
        file: File,
        offset: u64,
        len: u32,
    },
    /// The bytes, or `None` if the node does not have them.
    Response { id: u64, bytes: Option<Vec<u8>> },
    /// A step of the signing session `id` of the sender, a coordinator.
    Sign { id: u64, step: Step },
    /// The keyholder's answer to a step of the session `id`.
    Signed { id: u64, answer: Answer },
}

/// Two bytes; then, for a file of an attempt, the attempt's number and digest.
impl Write for File {
    fn write(&self, buf: &mut impl BufMut) {
        let (tag, of) = match self {
            Self::Public => ([0, 0], None),
            Self::Cpk => ([1, 0], None),
            Self::Sealed(index) => ([2, *index], None),
            Self::Attestation => ([3, 0], None),
            Self::Part(number, digest) => ([4, 0], Some((number, digest))),
            Self::Entrant(number, digest) => ([5, 0], Some((number, digest))),
        };
        buf.put_slice(&tag);
        if let Some((number, digest)) = of {
            number.write(buf);
            buf.put_slice(digest);
        }
    }
}

impl Read for File {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match <[u8; 2]>::read(buf)? {
            [0, 0] => Ok(Self::Public),
            [1, 0] => Ok(Self::Cpk),
            [2, index] => Ok(Self::Sealed(index)),
            [3, 0] => Ok(Self::Attestation),
            [4, 0] => Ok(Self::Part(u32::read(buf)?, <[u8; 32]>::read(buf)?)),
            [5, 0] => Ok(Self::Entrant(u32::read(buf)?, <[u8; 32]>::read(buf)?)),
            [tag, _] => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl EncodeSize for File {
    fn encode_size(&self) -> usize {
        match self {
            Self::Part(..) | Self::Entrant(..) => 2 + 4 + 32,
            _ => 2,
        }
    }
}

impl Write for Message {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Request {
                id,
                ceremony,
                file,
                offset,
                len,
            } => {
                0u8.write(buf);
                id.write(buf);
                ceremony.write(buf);
                file.write(buf);
                offset.write(buf);
                len.write(buf);
            }
            Self::Response { id, bytes } => {
                1u8.write(buf);
                id.write(buf);
                match bytes {
                    Some(bytes) => {
                        1u8.write(buf);
                        (bytes.len() as u32).write(buf);
                        buf.put_slice(bytes);
                    }
                    None => 0u8.write(buf),
                }
            }
            Self::Sign { id, step } => {
                2u8.write(buf);
                id.write(buf);
                step.write(buf);
            }
            Self::Signed { id, answer } => {
                3u8.write(buf);
                id.write(buf);
                answer.write(buf);
            }
        }
    }
}

impl Read for Message {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Request {
                id: u64::read(buf)?,
                ceremony: CeremonyId::read(buf)?,
                file: File::read(buf)?,
                offset: u64::read(buf)?,
                len: u32::read(buf)?,
            }),
            1 => {
                let id = u64::read(buf)?;
                let bytes = match u8::read(buf)? {
                    0 => None,
                    1 => {
                        let len = u32::read(buf)? as usize;
                        if len > PIECE as usize || len > buf.remaining() {
                            return Err(CodecError::InvalidLength(len));
                        }
                        let mut bytes = vec![0; len];
                        buf.copy_to_slice(&mut bytes);
                        Some(bytes)
                    }
                    tag => return Err(CodecError::InvalidEnum(tag)),
                };
                Ok(Self::Response { id, bytes })
            }
            2 => Ok(Self::Sign {
                id: u64::read(buf)?,
                step: Step::read(buf)?,
            }),
            3 => Ok(Self::Signed {
                id: u64::read(buf)?,
                answer: Answer::read(buf)?,
            }),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl EncodeSize for Message {
    fn encode_size(&self) -> usize {
        1 + 8
            + match self {
                Self::Request { ceremony, file, .. } => {
                    ceremony.encode_size() + file.encode_size() + 8 + 4
                }
                Self::Response { bytes, .. } => {
                    1 + bytes.as_ref().map_or(0, |bytes| 4 + bytes.len())
                }
                Self::Sign { step, .. } => step.encode_size(),
                Self::Signed { answer, .. } => answer.encode_size(),
            }
    }
}
