use alloc::vec::Vec;
use core::marker::PhantomData;

use elliptic_curve::array::typenum::Unsigned;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{
    AffinePoint, CurveArithmetic, FieldBytes, FieldBytesSize, PublicKey, SecretKey,
};
use zeroize::Zeroizing;

use super::{RandomSource, RawKeyPair};
use crate::Error;

/// The first byte of a compressed point whose y-coordinate is even.
const EVEN_Y: u8 = 0x02;

/// Diffie-Hellman on a NIST prime curve, shared by the functions that name
/// one.
///
/// A private key is a scalar the length of a field element, big-endian. A
/// public key is the x-coordinate of a point at the same length, the
/// compact representation of RFC 6090. A shared secret is the x-coordinate
/// of the agreed point.
pub(super) struct NistCurve<C> {
    curve: PhantomData<C>,
}

impl<C> NistCurve<C>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    pub(super) const PRIVATE_KEY_LENGTH: usize = FieldBytesSize::<C>::USIZE;
    pub(super) const PUBLIC_KEY_LENGTH: usize = FieldBytesSize::<C>::USIZE;

    /// The mask clears the bits of the first byte drawn that are above the
    /// group order's highest.
    pub(super) fn generate_key_pair(random: &mut dyn RandomSource, mask: u8) -> RawKeyPair {
        let private_key = Self::generate_private_key(random, mask);
        let scalar = Zeroizing::new(private_key.to_bytes());

        RawKeyPair {
            public_key: Self::encode_public_key(&private_key.public_key()),
            private_key: Zeroizing::new(scalar.to_vec()),
        }
    }

    /// An x-coordinate that no point on the curve has is rejected. The
    /// curve has prime order, so there are no points of small order to rule
    /// out.
    pub(super) fn agree(private_key: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Error> {
        let private_key = Self::decode_private_key(private_key)?;
        let public_key = Self::decode_public_key(public_key)?;

        Ok(private_key
            .diffie_hellman(&public_key)
            .raw_secret_bytes()
            .to_vec())
    }

    /// Draws a scalar's worth of bytes and masks the first, then draws
    /// again in the unlikely case that the result is zero or not below the
    /// group order.
    fn generate_private_key(random: &mut dyn RandomSource, mask: u8) -> SecretKey<C> {
        loop {
            let mut candidate = Zeroizing::new(FieldBytes::<C>::default());
            random.fill(&mut candidate);
            candidate[0] &= mask;

            if let Ok(private_key) = SecretKey::from_bytes(&candidate) {
                return private_key;
            }
        }
    }

    fn encode_public_key(public_key: &PublicKey<C>) -> Vec<u8> {
        public_key.to_sec1_point(true).as_bytes()[1..].to_vec()
    }

    /// Fails unless the scalar is the length of a field element, not zero
    /// and below the group order.
    fn decode_private_key(private_key: &[u8]) -> Result<SecretKey<C>, Error> {
        let private_key: &FieldBytes<C> = private_key
            .try_into()
            .map_err(|_| Error::InvalidKey("NIST curve private key has the wrong length"))?;

        SecretKey::from_bytes(private_key)
            .map_err(|_| Error::InvalidKey("NIST curve private key is out of range"))
    }

    /// Fails unless the bytes are an x-coordinate below the field prime
    /// that a point on the curve has.
    ///
    /// Two points share an x-coordinate, one the negation of the other, and
    /// both lead to the same shared secret. The one with an even y stands
    /// for either.
    fn decode_public_key(public_key: &[u8]) -> Result<PublicKey<C>, Error> {
        if public_key.len() != Self::PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidKey(
                "NIST curve public key has the wrong length",
            ));
        }

        let mut compressed = Vec::with_capacity(1 + public_key.len());
        compressed.push(EVEN_Y);
        compressed.extend_from_slice(public_key);

        PublicKey::from_sec1_bytes(&compressed).map_err(|_| {
            Error::InvalidKey("NIST curve public key is not the x-coordinate of a point")
        })
    }
}
