#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

// ========================================================================
// Floating-point operations: Spirix
// ========================================================================

// This file implements the FLR type on Spirix's ScalarF6E4: a 64-bit
// two's complement fraction and a 16-bit exponent, with no IEEE-754
// type or operation anywhere in the signing path.
//
// A value is fraction * 2^(exponent - 63) for a normal (the fraction
// read with its implicit sign, see Spirix's Scalar); Zero is the
// all-zeros pattern. There is one zero: it has no sign.
//
// Every operation is exact or floors its result to the 64-bit fraction
// (IEEE binary64 rounds to nearest at 53 bits), so each operation
// carries more than the 53 bits FN-DSA's analysis assumes, at a
// different rounding. Results are therefore not bit-identical to the
// IEEE backends, and the tests that pin exact IEEE outputs do not apply.
//
// Constant time: every value is held as Spirix's CtScalarF6E4, whose
// add, subtract, multiply, divide, square root, negate, floor, round
// and integer conversion run the same instructions at every input, and
// which has no operation that does not. The few operations written
// here on the fields directly (powers of two, the integer constructors,
// trunc) take the fields out with expose(), use masks and no branch,
// and put the result straight back; expose() is otherwise used only by
// the test-only functions.

use spirix::{CtScalarF6E4, ScalarF6E4};

#[derive(Clone, Copy)]
pub(crate) struct FLR(CtScalarF6E4);

impl core::fmt::Debug for FLR {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Test output only: this prints the value.
        let x = self.0.expose();
        write!(f, "FLR({:#018x}, {:#06x})", x.fraction, x.exponent)
    }
}

impl FLR {

    pub(crate) const ZERO: Self = Self(CtScalarF6E4::new(
        ScalarF6E4 { fraction: 0, exponent: 0 }));
    // Spirix has a single zero; the "negative zero" of the IEEE backends
    // is the same value. (It is only used by the hardware-float code
    // paths, which this backend switches off, and by tests.)
    #[allow(dead_code)]
    pub(crate) const NZERO: Self = Self::ZERO;
    pub(crate) const ONE: Self = Self::from_i64(1);

    #[inline(always)]
    pub(crate) const fn from_i64(j: i64) -> Self {
        Self::scaled(j, 0)
    }

    #[inline(always)]
    pub(crate) const fn from_i32(j: i32) -> Self {
        Self::scaled(j as i64, 0)
    }

    // Get j*2^sc, exactly: any 64-bit integer fits the fraction. This is
    // a const function (it builds the constant tables) and is also the
    // run-time integer conversion, so it is written without branches.
    #[inline(always)]
    pub(crate) const fn scaled(j: i64, sc: i32) -> Self {
        // Magnitude, with its top bit moved to the fraction's top bit.
        let neg = j >> 63;
        let mag = (j ^ neg).wrapping_sub(neg) as u64;
        let lz = mag.leading_zeros();
        let m = mag << (lz & 63);
        let nz = (((mag | mag.wrapping_neg()) >> 63) as i64).wrapping_neg();

        // A positive value stores m as it is. A negative one stores the
        // two's complement of m, except a power of two: -2^k is the
        // bottom of the binade below, fraction 0 at one exponent less.
        let pow2 = (((m << 1) == 0) as i64).wrapping_neg();
        let fraction = ((m as i64) & !neg)
            | ((m.wrapping_neg() as i64) & neg & !pow2);
        let logical = 63i32.wrapping_sub(lz as i32).wrapping_add(sc)
            .wrapping_add((neg & pow2) as i32);
        let exponent = (logical as i16) ^ i16::MIN;
        Self(CtScalarF6E4::new(ScalarF6E4 {
            fraction: fraction & nz,
            exponent: exponent & (nz as i16),
        }))
    }

    // Encode to 8 bytes (IEEE-754 binary64 format, little-endian).
    // This is meant for tests only; it rounds to 53 bits and does not
    // need to be constant-time.
    #[allow(dead_code)]
    pub(crate) fn encode(self) -> [u8; 8] {
        let x: f64 = self.0.expose().into();
        x.to_le_bytes()
    }

    // Decode from 8 bytes (IEEE-754 binary64 format, little-endian).
    // This is meant for tests only.
    #[allow(dead_code)]
    pub(crate) fn decode(src: &[u8]) -> Option<Self> {
        match src.len() {
            8 => Some(Self(CtScalarF6E4::new(ScalarF6E4::from(
                f64::from_le_bytes(*<&[u8; 8]>::try_from(src).unwrap()))))),
            _ => None,
        }
    }

    // Multiply by 2^k: add k to the exponent of a non-zero value (Zero
    // is the all-zeros exponent and stays there).
    #[inline(always)]
    fn mul2e(self, k: i16) -> Self {
        let x = self.0.expose();
        let e = x.exponent;
        let nz = (((e | e.wrapping_neg()) as u16 >> 15) as i16).wrapping_neg();
        Self(CtScalarF6E4::new(ScalarF6E4 {
            fraction: x.fraction,
            exponent: e.wrapping_add(k & nz),
        }))
    }

    #[inline(always)]
    pub(crate) fn half(self) -> Self {
        self.mul2e(-1)
    }

    #[allow(dead_code)]
    #[inline(always)]
    pub(crate) fn double(self) -> Self {
        self.mul2e(1)
    }

    #[inline(always)]
    pub(crate) fn mul2p63(self) -> Self {
        self.mul2e(63)
    }

    // Divide all values in the provided slice by 2^e, for e in the
    // 1 to 9 range (inclusive).
    #[allow(dead_code)]
    pub(crate) fn slice_div2e(f: &mut [FLR], e: u32) {
        let k = (e as i16).wrapping_neg();
        for i in 0..f.len() {
            f[i] = f[i].mul2e(k);
        }
    }

    // Round to the nearest integer, a tie going to the even one.
    #[inline]
    pub(crate) fn rint(self) -> i64 {
        self.0.round().to_i64()
    }

    #[inline(always)]
    pub(crate) fn floor(self) -> i64 {
        self.0.to_i64()
    }

    // Round toward zero: the floor, plus one for a negative value that
    // is not an integer.
    #[inline(always)]
    pub(crate) fn trunc(self) -> i64 {
        let x = self.0.expose();
        let f = self.0.floor().expose();
        let d = ((f.fraction ^ x.fraction) as u64)
            | (((f.exponent ^ x.exponent) as u16) as u64);
        let inexact = (d | d.wrapping_neg()) >> 63;
        // A normal value is negative when its stored top bit is clear.
        // (Zero has it clear as well, and is never inexact.)
        let negative = (!(x.fraction as u64)) >> 63;
        self.0.to_i64().wrapping_add((inexact & negative) as i64)
    }

    #[inline(always)]
    pub(crate) fn set_add(&mut self, other: Self) {
        self.0 = self.0 + other.0;
    }

    #[inline(always)]
    pub(crate) fn set_sub(&mut self, other: Self) {
        self.0 = self.0 - other.0;
    }

    #[inline(always)]
    pub(crate) fn set_neg(&mut self) {
        self.0 = -self.0;
    }

    #[inline(always)]
    pub(crate) fn set_mul(&mut self, other: Self) {
        self.0 = self.0 * other.0;
    }

    #[inline(always)]
    pub(crate) fn square(self) -> Self {
        Self(self.0.square())
    }

    #[inline(always)]
    pub(crate) fn set_div(&mut self, other: Self) {
        self.0 = self.0 / other.0;
    }

    #[allow(dead_code)]
    pub(crate) fn abs(self) -> Self {
        // This is for tests, thus it does not need to be constant-time.
        Self(CtScalarF6E4::new(self.0.expose().magnitude()))
    }

    #[inline(always)]
    pub(crate) fn sqrt(self) -> Self {
        Self(self.0.sqrt())
    }

    pub(crate) fn expm_p63(self, ccs: Self) -> u64 {
        // Same fixed-point evaluation as the other backends; the only
        // floating-point steps are the two conversions to integers.

        // The polynomial approximation of exp(-x) is from FACCT:
        //   https://eprint.iacr.org/2018/1234
        // Specifically, the values are extracted from the implementation
        // referenced by FACCT, available at:
        //   https://github.com/raykzhao/gaussian
        let mut y = Self::EXPM_COEFFS[0];
        let z = (self.mul2p63().trunc() as u64) << 1;

        // 64x64->128 multiplications are assumed constant-time, as in
        // the hardware-float backend on 64-bit platforms.
        for i in 1..Self::EXPM_COEFFS.len() {
            // Compute z*y over 128 bits, but keep only the top 64 bits.
            let yy = (z as u128) * (y as u128);
            y = Self::EXPM_COEFFS[i].wrapping_sub((yy >> 64) as u64);
        }

        // The scaling factor must be applied at the end. Since y is now
        // in fixed-point notation, we have to convert the factor to the
        // same format, and we do an extra integer multiplication.
        let z = (ccs.mul2p63().trunc() as u64) << 1;
        (((z as u128) * (y as u128)) >> 64) as u64
    }

    const EXPM_COEFFS: [u64; 13] = [
        0x00000004741183A3,
        0x00000036548CFC06,
        0x0000024FDCBF140A,
        0x0000171D939DE045,
        0x0000D00CF58F6F84,
        0x000680681CF796E3,
        0x002D82D8305B0FEA,
        0x011111110E066FD0,
        0x0555555555070F00,
        0x155555555581FF00,
        0x400000000002B400,
        0x7FFFFFFFFFFF4800,
        0x8000000000000000,
    ];
}

#[cfg(test)]
mod tests {
    use super::FLR;
    use spirix::ScalarF6E4;

    // xorshift64*: a fixed stream.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state >> 12;
        *state ^= *state << 25;
        *state ^= *state >> 27;
        state.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn integers() -> impl Iterator<Item = i64> {
        let mut state = 0x9E3779B97F4A7C15u64;
        let edges = [0i64, 1, -1, 2, -2, 3, -3, i64::MAX, i64::MIN,
            i64::MIN + 1, 1 << 62, -(1 << 62), (1 << 53) - 1, -(1 << 53)];
        edges.into_iter().chain((0..200000).map(move |_| {
            // Every magnitude, with the low bits random, all set or clear.
            let raw = next(&mut state) as i64;
            let shift = (next(&mut state) % 64) as u32;
            match next(&mut state) % 4 {
                0 => raw >> shift,
                1 => (1i64 << shift).wrapping_neg(),
                2 => 1i64 << shift,
                _ => (raw >> shift) | 1,
            }
        }))
    }

    #[test]
    fn integer_constructors_match_spirix() {
        for j in integers() {
            let ours = FLR::from_i64(j).0.expose();
            let theirs = ScalarF6E4::from(j);
            assert!(ours.fraction == theirs.fraction
                && ours.exponent == theirs.exponent,
                "from_i64({}): ({:#x}, {:#x}) against Spirix ({:#x}, {:#x})",
                j, ours.fraction, ours.exponent,
                theirs.fraction, theirs.exponent);
            // scaled(j, sc) is j times a power of two.
            for sc in [-128i32, -63, -1, 1, 40, 127] {
                let scaled = FLR::scaled(j, sc).0.expose();
                let power = FLR::scaled(1, sc).0.expose();
                let product = theirs * power;
                assert!(scaled.fraction == product.fraction
                    && scaled.exponent == product.exponent,
                    "scaled({}, {})", j, sc);
            }
        }
    }

    #[test]
    fn integer_rounding() {
        for j in integers() {
            let x = FLR::from_i64(j);
            assert!(x.rint() == j && x.floor() == j && x.trunc() == j);
            // Quarters around small integers: floor, trunc and
            // round-half-to-even against integer arithmetic.
            let q = j >> 40;
            let x = FLR::scaled(q, -2);
            let floor = q >> 2;
            let trunc = q / 4;
            let rem = q & 3;
            let rint = floor + match rem {
                0 | 1 => 0,
                3 => 1,
                _ => floor & 1,
            };
            assert!(x.floor() == floor, "floor({}/4)", q);
            assert!(x.trunc() == trunc, "trunc({}/4)", q);
            assert!(x.rint() == rint, "rint({}/4)", q);
            assert!(x.half().double().floor() == floor);
            assert!(FLR::from_i64(q).mul2p63().0.expose().exponent
                == FLR::scaled(q, 63).0.expose().exponent);
        }
    }

    // A value built from a 53-bit integer and a power of two is an
    // IEEE-754 binary64 value exactly, so its encoding is that value.
    #[test]
    fn encode_exact() {
        for j in integers() {
            let j = j >> 11;
            for sc in [-100i32, -52, 0, 20] {
                let want = (j as f64) * 2f64.powi(sc);
                let got = f64::from_le_bytes(FLR::scaled(j, sc).encode());
                assert!(want == got, "encode(scaled({}, {})): {} against {}",
                    j, sc, got, want);
            }
        }
    }
}
