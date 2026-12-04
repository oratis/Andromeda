//! Limits and cumulative usage carried by schema v2. Each absent limit is unlimited.

use serde::{Deserialize, Deserializer, Serialize};

use crate::encoding::object;

fn tighter(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.min(b)),
        _ => left.or(right),
    }
}

// Budget and Usage use the same field order for the wire format and for
// reporting the first exhausted dimension.
macro_rules! budget_dimensions {
    ($($field:ident => $dimension:ident = $name:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
        pub struct Budget {
            $(pub $field: Option<u64>),+
        }

        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
        pub struct Usage {
            $(pub $field: u64),+
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields<T> {
            $($field: T),+
        }

        impl<'de> Deserialize<'de> for Budget {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let fields: Fields<Option<u64>> = object(deserializer)?;
                Ok(Self { $($field: fields.$field),+ })
            }
        }

        impl<'de> Deserialize<'de> for Usage {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let fields: Fields<u64> = object(deserializer)?;
                Ok(Self { $($field: fields.$field),+ })
            }
        }

        crate::encoding::string_enum! {
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub enum BudgetDimension {
                $($dimension => $name),+
            }
        }

        impl Budget {
            /// Find the first finite limit reached or exceeded, in schema order.
            #[must_use]
            pub fn exhausted_by(&self, used: &Usage) -> Option<BudgetDimension> {
                [$( (BudgetDimension::$dimension, self.$field, used.$field) ),+]
                    .into_iter()
                    .find(|(_, limit, count)| limit.is_some_and(|cap| *count >= cap))
                    .map(|(dimension, _, _)| dimension)
            }

            /// Half the unspent allowance in each dimension, rounded down.
            #[must_use]
            pub fn half_remaining(&self, used: &Usage) -> Self {
                Self { $($field: self.$field.map(|cap| cap.saturating_sub(used.$field) / 2)),+ }
            }

            /// Apply both budgets, retaining the tighter finite limit for each dimension.
            #[must_use]
            pub fn intersect(&self, other: &Self) -> Self {
                Self { $($field: tighter(self.$field, other.$field)),+ }
            }
        }

        impl Usage {
            /// Add each counter independently, capping overflow at `u64::MAX`.
            #[must_use]
            pub fn saturating_add(&self, other: &Self) -> Self {
                Self { $($field: self.$field.saturating_add(other.$field)),+ }
            }
        }
    };
}

budget_dimensions! {
    uses => Uses = "uses",
    requests => Requests = "requests",
    tokens_in => TokensIn = "tokens_in",
    tokens_out => TokensOut = "tokens_out",
    cost_usd_micros => CostUsdMicros = "cost_usd_micros",
    wall_seconds => WallSeconds = "wall_seconds",
    cpu_seconds => CpuSeconds = "cpu_seconds",
    egress_bytes => EgressBytes = "egress_bytes",
}
