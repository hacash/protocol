use sys::Ret;

use crate::types::*;
use crate::Fold64;
use crate::{json_expect_quoted_decoded, json_split_array, FromJSON, JSONFormater, ToJSON};

impl ToJSON for Address {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        let mut s = String::with_capacity(40);
        s.push('"');
        s.push_str(&self.to_readable());
        s.push('"');
        s
    }
}

impl<C: crate::Admission> FromJSON<C> for Address {
    fn from_json(&mut self, json: &str, ctx: C) -> Ret<()> {
        let raw = json_expect_quoted_decoded(json)?;
        let raw = raw.trim();
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            let data = hex::decode(hex).map_err(|e| {
                sys::errc(
                    sys::codes::INVALID_FORMAT,
                    format!("address hex invalid: {e}"),
                )
            })?;
            if data.len() != Address::SIZE {
                return errf!(
                    "address hex length {} invalid, expected {}",
                    data.len(),
                    Address::SIZE
                );
            }
            let mut bytes = [0u8; Address::SIZE];
            bytes.copy_from_slice(&data);
            let address = Address::from(bytes);
            if !address.is_supported_by(ctx.admission()) {
                return errf!("address version {} not supported", address.version());
            }
            *self = address;
            return Ok(());
        }
        *self = Address::from_readable(raw, ctx)?;
        Ok(())
    }
}

impl ToJSON for Amount {
    fn to_json_fmt(&self, fmt: &JSONFormater) -> String {
        let mut s = String::new();
        s.push('"');
        if fmt.unit.is_empty() {
            s.push_str(&self.to_fin_string());
        } else {
            s.push_str(&self.to_unit_string(&fmt.unit));
        }
        s.push('"');
        s
    }
}

impl<C: Copy> FromJSON<C> for Amount {
    fn from_json(&mut self, json: &str, _ctx: C) -> Ret<()> {
        *self = Amount::from(&json_expect_quoted_decoded(json)?)?;
        Ok(())
    }
}

/// Diamond name lists keep the legacy CSV-string JSON contract instead of the
/// generic list array: `"WTYUIA,HYXYHY"`. `FromJSON` accepts the quoted CSV
/// string (comma-separated or directly concatenated) and the array form.
macro_rules! impl_diamond_name_list_json {
    ($($name:ident),+ $(,)?) => {
        $(
            impl ToJSON for $name {
                fn to_json_fmt(&self, fmt: &JSONFormater) -> String {
                    let joined = if fmt.diamond_list_csv {
                        self.splitstr()
                    } else {
                        self.readable()
                    };
                    let mut s = String::with_capacity(
                        2 + self.length() * (DiamondName::SIZE + 1),
                    );
                    s.push('"');
                    s.push_str(&joined);
                    s.push('"');
                    s
                }
            }

            impl<C: Copy> FromJSON<C> for $name {
                fn from_json(&mut self, json: &str, _ctx: C) -> Ret<()> {
                    let tmp = if json.trim().starts_with('[') {
                        let items = json_split_array(json)?;
                        let mut names = Vec::with_capacity(items.len());
                        for item in items {
                            let mut name = DiamondName::default();
                            name.from_json(item, ())?;
                            names.push(name);
                        }
                        $name::from(names)?
                    } else {
                        $name::from_readable(&json_expect_quoted_decoded(json)?)?
                    };
                    tmp.check()?;
                    *self = tmp;
                    Ok(())
                }
            }
        )+
    };
}

impl_diamond_name_list_json!(DiamondNameListMax200, DiamondNameListMax60000);

impl ToJSON for DiamondName {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        let mut s = String::with_capacity(self.as_ref().len() + 2);
        s.push('"');
        s.push_str(&self.to_readable());
        s.push('"');
        s
    }
}

impl<C: Copy> FromJSON<C> for DiamondName {
    fn from_json(&mut self, json: &str, _ctx: C) -> Ret<()> {
        let raw = json_expect_quoted_decoded(json)?;
        *self = DiamondName::from_readable(raw.trim())?;
        Ok(())
    }
}

impl ToJSON for SatoshiAuto {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        self.uint().to_string()
    }
}

impl<C: Copy> FromJSON<C> for SatoshiAuto {
    fn from_json(&mut self, json: &str, _ctx: C) -> Ret<()> {
        let mut value = Fold64::default();
        value.from_json(json, ())?;
        *self = SatoshiAuto::from_satoshi(&Satoshi::from(value.uint()))?;
        Ok(())
    }
}

impl ToJSON for DiamondNumberAuto {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        self.uint().to_string()
    }
}

impl<C: Copy> FromJSON<C> for DiamondNumberAuto {
    fn from_json(&mut self, json: &str, _ctx: C) -> Ret<()> {
        let mut value = Fold64::default();
        value.from_json(json, ())?;
        if value.uint() > DiamondNumber::MAX as u64 {
            return errf!("diamond number {} exceeds max", value.uint());
        }
        *self = DiamondNumberAuto::from_diamond(&DiamondNumber::from(value.uint() as u32));
        Ok(())
    }
}
