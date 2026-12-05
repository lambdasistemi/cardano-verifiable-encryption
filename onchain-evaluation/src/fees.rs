//! What the ledger charges: the fee of a transaction and the least ada an output must hold.
//!
//! Every figure is an integer of lovelace computed with exact integer arithmetic from the
//! committed protocol parameters; a price is a ratio, never a float.

/// A non-negative ratio.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ratio {
    pub numerator: u128,
    pub denominator: u128,
}

impl Ratio {
    /// The ratio a decimal number written as text stands for: `15`, `0.0577` or `7.21e-5`.
    pub fn from_decimal(text: &str) -> Result<Ratio, String> {
        let wrong = || format!("{text} is not a decimal number");
        let (mantissa, exponent) = match text.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, exponent.parse::<i32>().map_err(|_| wrong())?),
            None => (text, 0),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits: u128 = format!("{whole}{fraction}").parse().map_err(|_| wrong())?;
        let scale = fraction.len() as i32 - exponent;
        let ten = |power: i32| 10u128.checked_pow(power as u32).ok_or_else(wrong);
        if scale >= 0 {
            Ok(Ratio {
                numerator: digits,
                denominator: ten(scale)?,
            })
        } else {
            Ok(Ratio {
                numerator: digits.checked_mul(ten(-scale)?).ok_or_else(wrong)?,
                denominator: 1,
            })
        }
    }
}

/// The parameters that decide a fee and a deposit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fees {
    /// Lovelace for each byte of a transaction.
    pub per_byte: u64,
    /// Lovelace for every transaction.
    pub constant: u64,
    /// Lovelace of deposit for each byte of an output, over the 160 bytes the ledger adds.
    pub per_output_byte: u64,
    /// Lovelace for each unit of memory a script is given.
    pub price_memory: Ratio,
    /// Lovelace for each step a script is given.
    pub price_steps: Ratio,
    /// Lovelace for each byte of reference script a transaction uses, in the first tier.
    pub per_reference_script_byte: Ratio,
}

/// The bytes of reference scripts in one tier of their price; each tier costs a fifth more for a
/// byte than the one before.
const TIER: u128 = 25_600;
/// The tiers this function counts. The ledger refuses a transaction whose reference scripts are
/// above 200 KiB, which is eight tiers.
const TIERS: u32 = 16;

/// The price of the reference scripts of a transaction as the ledger counts it: the first 25,600
/// bytes at the first price, the next 25,600 at six fifths of it, and so on, rounded down once
/// (`tierRefScriptFee` takes the floor, where the price of the units is rounded up).
pub fn reference_script_fee(fees: &Fees, bytes: usize) -> u128 {
    let price = fees.per_reference_script_byte;
    // Every term is over the common denominator `price.denominator * 5^TIERS`.
    let mut numerator: u128 = 0;
    let mut remaining = (bytes as u128).min(TIER * TIERS as u128);
    for tier in 0..TIERS {
        let in_tier = remaining.min(TIER);
        numerator += in_tier * price.numerator * 6u128.pow(tier) * 5u128.pow(TIERS - tier);
        remaining -= in_tier;
    }
    numerator / (price.denominator * 5u128.pow(TIERS))
}

/// The fee of a transaction of `size` bytes whose scripts spend `memory` and `steps`, and that
/// uses `reference_script_bytes` bytes of reference scripts.
pub fn transaction_fee(
    fees: &Fees,
    size: usize,
    memory: u64,
    steps: u64,
    reference_script_bytes: usize,
) -> u64 {
    let size_charge = fees.per_byte as u128 * size as u128 + fees.constant as u128;
    // The price of the units is one ratio, rounded up once.
    let memory_price = fees.price_memory;
    let steps_price = fees.price_steps;
    let units = (memory as u128 * memory_price.numerator * steps_price.denominator
        + steps as u128 * steps_price.numerator * memory_price.denominator)
        .div_ceil(memory_price.denominator * steps_price.denominator);
    u64::try_from(size_charge + units + reference_script_fee(fees, reference_script_bytes))
        .expect("a fee in lovelace fits 64 bits")
}

/// The least ada that the output (its CBOR) must hold.
pub fn minimum_deposit(fees: &Fees, output: &[u8]) -> u64 {
    (160 + output.len() as u64) * fees.per_output_byte
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(number: u64) -> Ratio {
        Ratio {
            numerator: number as u128,
            denominator: 1,
        }
    }

    fn fees() -> Fees {
        Fees {
            per_byte: 44,
            constant: 155_381,
            per_output_byte: 4_310,
            // 577/10000 for memory and 721/10000000 for steps
            price_memory: Ratio {
                numerator: 577,
                denominator: 10_000,
            },
            price_steps: Ratio {
                numerator: 721,
                denominator: 10_000_000,
            },
            per_reference_script_byte: whole(15),
        }
    }

    #[test]
    fn a_fee_without_scripts_is_the_size_charge_and_the_constant() {
        assert_eq!(transaction_fee(&fees(), 300, 0, 0, 0), 44 * 300 + 155_381);
    }

    #[test]
    fn the_price_of_units_is_rounded_up_to_a_lovelace() {
        // 1000 memory cost 57.7 lovelace and 1000 steps cost 0.0721: 57.7721 rounds up to 58.
        assert_eq!(transaction_fee(&fees(), 0, 1_000, 1_000, 0), 155_381 + 58);
        // Exactly 577 memory-tenthousandths: 10000 memory cost 577 lovelace with no remainder.
        assert_eq!(transaction_fee(&fees(), 0, 10_000, 0, 0), 155_381 + 577);
        // One more step is still below the next lovelace and must round up, not down.
        assert_eq!(transaction_fee(&fees(), 0, 10_000, 1, 0), 155_381 + 578);
    }

    #[test]
    fn each_byte_of_reference_script_is_charged() {
        assert_eq!(
            transaction_fee(&fees(), 0, 0, 0, 1_866),
            155_381 + 15 * 1_866
        );
    }

    #[test]
    fn the_price_of_a_byte_of_reference_script_rises_by_a_fifth_for_each_25600_bytes() {
        // 25600 bytes at 15, then 4400 bytes at 18.
        assert_eq!(
            transaction_fee(&fees(), 0, 0, 0, 30_000),
            155_381 + 25_600 * 15 + 4_400 * 18
        );
        // The third tier: 25600 at 15, 25600 at 18, 100 at 21.6, rounded up as a whole.
        assert_eq!(
            transaction_fee(&fees(), 0, 0, 0, 51_300),
            155_381 + 25_600 * 15 + 25_600 * 18 + 2_160
        );
    }

    #[test]
    fn a_decimal_number_is_the_exact_ratio_it_is_written_as() {
        let ratio = |text: &str| Ratio::from_decimal(text).expect("a ratio");
        assert_eq!(ratio("15"), whole(15));
        assert_eq!(
            ratio("0.0577"),
            Ratio {
                numerator: 577,
                denominator: 10_000
            }
        );
        assert_eq!(
            ratio("7.21e-5"),
            Ratio {
                numerator: 721,
                denominator: 10_000_000
            }
        );
        assert_eq!(ratio("1.5e2"), whole(150));
        assert!(Ratio::from_decimal("-1").is_err());
        assert!(Ratio::from_decimal("one").is_err());
    }

    #[test]
    fn the_price_of_reference_scripts_is_rounded_down_and_the_price_of_units_up() {
        let half = Fees {
            per_reference_script_byte: Ratio {
                numerator: 1,
                denominator: 2,
            },
            ..fees()
        };
        // Three bytes at half a lovelace are one and a half: the ledger takes the floor.
        assert_eq!(transaction_fee(&half, 0, 0, 0, 3), 155_381 + 1);
        // The price of the units is the other way: the least step above 577 is a whole lovelace more.
        assert_eq!(transaction_fee(&half, 0, 10_000, 1, 0), 155_381 + 578);
    }

    #[test]
    fn a_deposit_is_the_price_of_the_output_and_its_160_bytes() {
        assert_eq!(minimum_deposit(&fees(), &[0u8; 100]), (160 + 100) * 4_310);
    }
}
