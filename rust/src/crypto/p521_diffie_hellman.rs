use alloc::vec::Vec;

use p521::NistP521;

use super::nist_curve::NistCurve;
use super::{DiffieHellman, RandomSource, RawKeyPair};
use crate::Error;

/// The group order has 521 bits, seven fewer than a private key has.
const LEADING_BYTE_MASK: u8 = 0x01;

/// NIST P-521, as "P521" in a Noise protocol name.
///
/// A private key is a scalar of 66 bytes, big-endian. A public key is the
/// x-coordinate of a point, big-endian at 66 bytes. A shared secret is the
/// x-coordinate of the agreed point, in the same form.
#[derive(Debug, Clone, Copy, Default)]
pub struct P521DiffieHellman;

impl DiffieHellman for P521DiffieHellman {
    fn name(&self) -> &'static str {
        "P521"
    }

    fn public_key_length(&self) -> usize {
        NistCurve::<NistP521>::PUBLIC_KEY_LENGTH
    }

    fn private_key_length(&self) -> usize {
        NistCurve::<NistP521>::PRIVATE_KEY_LENGTH
    }

    /// Draws 66 bytes and clears the seven bits above the group order's
    /// 521, then draws again in the unlikely case that the result is zero or
    /// not below the order.
    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair {
        NistCurve::<NistP521>::generate_key_pair(random, LEADING_BYTE_MASK)
    }

    /// A point that is not on the curve is rejected. The curve has prime
    /// order, so there are no points of small order to rule out.
    fn agree(&self, private_key: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Error> {
        NistCurve::<NistP521>::agree(private_key, public_key)
    }
}
