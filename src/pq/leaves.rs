//! The leaf counter of a threshold leanXMSS key, a part of the replicated state: the block that
//! authorizes a duty of the key takes the next leaf, so every node agrees on it and no leaf is
//! given to two duties. A key's leaves are not renewed: when they are used, it signs no more.

use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt as _, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaves {
    /// The next leaf to give.
    next: u32,
    /// How many leaves the key has.
    count: u32,
}

impl Leaves {
    /// The counter of a new key of `count` leaves.
    pub fn new(count: u32) -> Self {
        Self { next: 0, count }
    }

    /// Takes the next leaf. `None` when every leaf is taken.
    pub fn take(&mut self) -> Option<u32> {
        let leaf = self.next;
        (leaf < self.count).then(|| {
            self.next += 1;
            leaf
        })
    }

    /// Passes over the leaves below `leaf`: the next one taken is `leaf` or after it. Leaves
    /// are never given back.
    pub fn skip_to(&mut self, leaf: u32) {
        self.next = self.next.max(leaf.min(self.count));
    }

    /// The next leaf to give.
    pub fn next(&self) -> u32 {
        self.next
    }

    /// Leaves not yet taken.
    pub fn remaining(&self) -> u32 {
        self.count - self.next
    }
}

impl Write for Leaves {
    fn write(&self, buf: &mut impl BufMut) {
        self.next.write(buf);
        self.count.write(buf);
    }
}

impl Read for Leaves {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let next = u32::read(buf)?;
        let count = u32::read(buf)?;
        if next > count {
            return Err(CodecError::Invalid(
                "Leaves",
                "more leaves taken than the key has",
            ));
        }
        Ok(Self { next, count })
    }
}

impl FixedSize for Leaves {
    const SIZE: usize = 2 * u32::SIZE;
}

#[cfg(kani)]
#[path = "../../formal/kani/leaves.rs"]
mod proofs;

#[cfg(test)]
#[path = "../../tests/unit/pq/leaves.rs"]
mod tests;
