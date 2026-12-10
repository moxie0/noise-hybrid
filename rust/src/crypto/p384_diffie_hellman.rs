use alloc::vec::Vec;

use p384::NistP384;

use super::nist_curve::NistCurve;
use super::{DiffieHellman, RandomSource, RawKeyPair};
use crate::Error;

/// The group order has 384 bits, as many as a private key has.
const LEADING_BYTE_MASK: u8 = 0xff;

/// NIST P-384, as "P384" in a Noise protocol name.
///
/// A private key is a scalar of 48 bytes, big-endian. A public key is the
/// x-coordinate of a point, big-endian at 48 bytes. A shared secret is the
/// x-coordinate of the agreed point, in the same form.
#[derive(Debug, Clone, Copy, Default)]
pub struct P384DiffieHellman;

impl DiffieHellman for P384DiffieHellman {
    fn name(&self) -> &'static str {
        "P384"
    }

    fn public_key_length(&self) -> usize {
        NistCurve::<NistP384>::PUBLIC_KEY_LENGTH
    }

    fn private_key_length(&self) -> usize {
        NistCurve::<NistP384>::PRIVATE_KEY_LENGTH
    }

    /// Draws 48 bytes, then draws again in the unlikely case that the result
    /// is zero or not below the group order.
    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair {
        NistCurve::<NistP384>::generate_key_pair(random, LEADING_BYTE_MASK)
    }

    /// A point that is not on the curve is rejected. The curve has prime
    /// order, so there are no points of small order to rule out.
    fn agree(&self, private_key: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Error> {
        NistCurve::<NistP384>::agree(private_key, public_key)
    }
}
