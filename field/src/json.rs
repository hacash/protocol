use sys::Ret;

use crate::{json_expect_quoted_decoded, json_expect_unquoted};

/// Parse an action JSON `kind` value: the numeric id `kind`, or a string equal
/// to the action's registered `name`. Returns the numeric kind so callers can
/// build the `Uint2` field. Both the registry dispatch and the action's own
/// `FromJSON` accept the name form, so `"kind":"transfer_hac_to"` and
/// `"kind":1` decode identically.
pub fn json_action_kind(kind_raw: &str, name: &str, kind: u16) -> Ret<u16> {
    if let Ok(raw) = json_expect_unquoted(kind_raw) {
        let parsed: u16 = raw.parse().map_err(|_| {
            sys::errc(
                sys::codes::INVALID_FORMAT,
                "action kind must be a number or its registered name",
            )
        })?;
        if parsed != kind {
            return normalf!("action kind mismatch: expected {} got {}", kind, parsed);
        }
        return Ok(kind);
    }
    if let Ok(decoded) = json_expect_quoted_decoded(kind_raw) {
        if decoded.trim() == name {
            return Ok(kind);
        }
        return normalf!(
            "action kind name {} does not match {}",
            decoded.trim(),
            name
        );
    }
    errf!("action kind must be a number or its registered name")
}

/// Generate the wire-action JSON object: numeric `kind` plus action body fields.
/// Irregular actions share this without depending on the protocol-facing `base` crate.
#[macro_export]
macro_rules! impl_action_json {
    ($class:ty { $($field:ident),* $(,)? }) => {
        impl $crate::ToJSON for $class {
            fn to_json_fmt(&self, fmt: &$crate::JSONFormater) -> String {
                let mut s = String::new();
                s.push_str("{\"kind\":");
                s.push_str(&$crate::ToJSON::to_json_fmt(&self.kind, fmt));
                $(
                    s.push(',');
                    s.push('"');
                    s.push_str(stringify!($field));
                    s.push_str("\":");
                    s.push_str(&$crate::ToJSON::to_json_fmt(&self.$field, fmt));
                )*
                s.push('}');
                s
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::{Amount, JSONFormater, Json};

    #[test]
    fn writer_uses_the_amount_unit() {
        let fmt = JSONFormater {
            unit: "zhu".to_owned(),
            ..Default::default()
        };
        let mut out = Json::with_formater(fmt);
        out.field("fee", &Amount::from("1:244").unwrap());
        out.finish();
        assert_eq!(out.to_string(), "{\"fee\":\"10000\"}");
    }
}
