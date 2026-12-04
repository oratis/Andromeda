//! The optional price table in `models/providers.toml` (T05 §4.4.4).
//!
//! Disabled by default; product semantics are in F05. Rates are in millionths
//! of a dollar per million tokens (integers), so cost arithmetic never uses
//! floating point.

use std::collections::BTreeMap;

use andromeda_core::ProviderId;
use serde::{Deserialize, Serialize};

use super::providers::{ModelPattern, Provider};
use super::{Layer, ModelsError};

/// What a `cost_usd_micros` budget does with a model that has no price row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unpriced {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct RawPricing {
    enabled: bool,
    unpriced: Unpriced,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPrice {
    provider: ProviderId,
    models: Vec<String>,
    input_usd_micros_per_mtok: u64,
    output_usd_micros_per_mtok: u64,
    cache_read_usd_micros_per_mtok: Option<u64>,
    cache_write_usd_micros_per_mtok: Option<u64>,
}

/// One price row. Cache rates default to the input rate, which can only
/// over-estimate the cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceRow {
    pub provider: ProviderId,
    pub models: Vec<ModelPattern>,
    pub input_usd_micros_per_mtok: u64,
    pub output_usd_micros_per_mtok: u64,
    pub cache_read_usd_micros_per_mtok: u64,
    pub cache_write_usd_micros_per_mtok: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pricing {
    pub enabled: bool,
    pub unpriced: Unpriced,
    pub rows: Vec<PriceRow>,
}

impl Pricing {
    pub(super) fn compile(
        raw: Option<RawPricing>,
        rows: Vec<RawPrice>,
        providers: &BTreeMap<ProviderId, Provider>,
    ) -> Result<Self, ModelsError> {
        let raw = raw.unwrap_or_default();
        let rows = rows
            .into_iter()
            .enumerate()
            .map(|(index, row)| {
                let location = format!("price[{index}]");
                if !providers.contains_key(&row.provider) {
                    return Err(ModelsError::new(
                        Layer::Overlay,
                        &location,
                        format!("provider {:?} is not registered", row.provider.as_str()),
                    ));
                }
                if row.models.is_empty() {
                    return Err(ModelsError::new(
                        Layer::Overlay,
                        &location,
                        "models must not be empty",
                    ));
                }
                let models = row
                    .models
                    .iter()
                    .map(|text| ModelPattern::parse(text))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|message| ModelsError::new(Layer::Overlay, &location, message))?;
                Ok(PriceRow {
                    provider: row.provider,
                    models,
                    input_usd_micros_per_mtok: row.input_usd_micros_per_mtok,
                    output_usd_micros_per_mtok: row.output_usd_micros_per_mtok,
                    cache_read_usd_micros_per_mtok: row
                        .cache_read_usd_micros_per_mtok
                        .unwrap_or(row.input_usd_micros_per_mtok),
                    cache_write_usd_micros_per_mtok: row
                        .cache_write_usd_micros_per_mtok
                        .unwrap_or(row.input_usd_micros_per_mtok),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            enabled: raw.enabled,
            unpriced: raw.unpriced,
            rows,
        })
    }

    /// The first row, in file order, whose provider and model match.
    #[must_use]
    pub fn price_for(&self, provider: &ProviderId, model: &str) -> Option<&PriceRow> {
        self.rows.iter().find(|row| {
            &row.provider == provider && row.models.iter().any(|pattern| pattern.matches(model))
        })
    }
}

impl PriceRow {
    /// ⌈Σ tokens × rate / 1 000 000⌉ in u128, saturating at `u64::MAX`
    /// (T05 §4.8.1).
    #[must_use]
    pub fn cost_usd_micros(
        &self,
        input: u64,
        output: u64,
        cache_read: u64,
        cache_write: u64,
    ) -> u64 {
        let total = [
            (input, self.input_usd_micros_per_mtok),
            (output, self.output_usd_micros_per_mtok),
            (cache_read, self.cache_read_usd_micros_per_mtok),
            (cache_write, self.cache_write_usd_micros_per_mtok),
        ]
        .iter()
        .map(|(tokens, rate)| u128::from(*tokens) * u128::from(*rate))
        .fold(0u128, u128::saturating_add);
        u64::try_from(total.div_ceil(1_000_000)).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{BUILTIN_PROVIDERS, compile_providers};

    fn pricing(overlay: &str) -> Result<Pricing, ModelsError> {
        compile_providers(BUILTIN_PROVIDERS, Some(&format!("schema = 1\n{overlay}")))
            .map(|registry| registry.pricing().clone())
    }

    /// The T05 §4.4.4 example (illustrative rates, not a real price list).
    const DOCUMENTED: &str = r#"
[pricing]
enabled = false
unpriced = "deny"

[[price]]
provider = "anthropic"
models = ["claude-example-*"]
input_usd_micros_per_mtok = 1000000
output_usd_micros_per_mtok = 5000000
cache_read_usd_micros_per_mtok = 100000
cache_write_usd_micros_per_mtok = 1250000
"#;

    #[test]
    fn the_documented_table_compiles_and_prices_by_first_match() {
        let table = pricing(&format!(
            "{DOCUMENTED}\n[[price]]\nprovider = \"anthropic\"\nmodels = [\"claude-*\"]\n\
             input_usd_micros_per_mtok = 7\noutput_usd_micros_per_mtok = 9\n"
        ))
        .unwrap();
        assert!(!table.enabled);
        assert_eq!(table.unpriced, Unpriced::Deny);
        let anthropic = ProviderId::new("anthropic").unwrap();
        let row = table.price_for(&anthropic, "claude-example-1").unwrap();
        assert_eq!(row.output_usd_micros_per_mtok, 5_000_000);
        let fallback = table.price_for(&anthropic, "claude-other").unwrap();
        assert_eq!(
            fallback.cache_read_usd_micros_per_mtok, 7,
            "defaults to input"
        );
        assert!(
            table
                .price_for(&ProviderId::new("openai").unwrap(), "claude-example-1")
                .is_none()
        );
    }

    #[test]
    fn cost_rounds_up_and_saturates() {
        let table = pricing(DOCUMENTED).unwrap();
        let row = &table.rows[0];
        // 1210 in × $1/M + 912 out × $5/M + 46000 cache read × $0.1/M + 1000 cache write × $1.25/M
        assert_eq!(
            row.cost_usd_micros(1210, 912, 46_000, 1000),
            1210 + 4560 + 4600 + 1250
        );
        assert_eq!(
            row.cost_usd_micros(1, 0, 0, 0),
            1,
            "a fraction of a micro rounds up"
        );
        assert_eq!(row.cost_usd_micros(0, 0, 0, 0), 0);
        assert_eq!(
            row.cost_usd_micros(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
            u64::MAX
        );
        // Review of #105: four maximal products overflow u128 when added.
        let maximal = PriceRow {
            input_usd_micros_per_mtok: u64::MAX,
            output_usd_micros_per_mtok: u64::MAX,
            cache_read_usd_micros_per_mtok: u64::MAX,
            cache_write_usd_micros_per_mtok: u64::MAX,
            ..row.clone()
        };
        assert_eq!(
            maximal.cost_usd_micros(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
            u64::MAX
        );
    }

    #[test]
    fn rows_must_name_a_registered_provider_and_valid_models() {
        assert!(pricing("[[price]]\nprovider = \"nobody\"\nmodels = [\"x\"]\ninput_usd_micros_per_mtok = 1\noutput_usd_micros_per_mtok = 1\n")
            .unwrap_err().to_string().contains("not registered"));
        assert!(pricing("[[price]]\nprovider = \"openai\"\nmodels = []\ninput_usd_micros_per_mtok = 1\noutput_usd_micros_per_mtok = 1\n")
            .unwrap_err().to_string().contains("empty"));
        assert!(pricing("[[price]]\nprovider = \"openai\"\nmodels = [\"x\"]\ninput_usd_micros_per_mtok = -1\noutput_usd_micros_per_mtok = 1\n").is_err());
        assert!(pricing("[pricing]\nunpriced = \"maybe\"\n").is_err());
    }
}
