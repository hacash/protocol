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

impl FromJSON for Address {
    fn from_json(&mut self, json: &str) -> Ret<()> {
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
            *self = Address::from(bytes);
            if !self.is_supported() {
                return errf!("address version {} not supported", self.version());
            }
            return Ok(());
        }
        *self = Address::from_readable(raw)?;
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

impl FromJSON for Amount {
    fn from_json(&mut self, json: &str) -> Ret<()> {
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

            impl FromJSON for $name {
                fn from_json(&mut self, json: &str) -> Ret<()> {
                    let tmp = if json.trim().starts_with('[') {
                        let items = json_split_array(json)?;
                        let mut names = Vec::with_capacity(items.len());
                        for item in items {
                            let mut name = DiamondName::default();
                            name.from_json(item)?;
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

impl FromJSON for DiamondName {
    fn from_json(&mut self, json: &str) -> Ret<()> {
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

impl FromJSON for SatoshiAuto {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        let mut value = Fold64::default();
        value.from_json(json)?;
        *self = SatoshiAuto::from_satoshi(&Satoshi::from(value.uint()))?;
        Ok(())
    }
}

impl ToJSON for DiamondNumberAuto {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        self.uint().to_string()
    }
}

impl FromJSON for DiamondNumberAuto {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        let mut value = Fold64::default();
        value.from_json(json)?;
        if value.uint() > DiamondNumber::MAX as u64 {
            return errf!("diamond number {} exceeds max", value.uint());
        }
        *self = DiamondNumberAuto::from_diamond(&DiamondNumber::from(value.uint() as u32));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Fixed, JSONBinaryFormat};

    fn sample_sign() -> Sign {
        Sign {
            publickey: Fixed::from([0x02; Sign::PUBLICKEY_SIZE]),
            signature: Fixed::from([0xab; Sign::SIGNATURE_SIZE]),
        }
    }

    fn sample_sign_json() -> String {
        let pk = hex::encode([0x02u8; 33]);
        let sig = hex::encode([0xabu8; 64]);
        format!("{{\"publickey\":\"0x{pk}\",\"signature\":\"0x{sig}\"}}")
    }

    #[test]
    fn sign_json_matches_old_object_form() {
        let sign = sample_sign();
        let json = sign.to_json();
        let pk = sign.publickey.to_json();
        let sig = sign.signature.to_json();
        assert_eq!(json, format!("{{\"publickey\":{pk},\"signature\":{sig}}}"));

        let mut back = Sign::default();
        back.from_json(&json).unwrap();
        assert_eq!(back, sign);
    }

    #[test]
    fn sign_json_rejects_concatenated_hex_and_incomplete_objects() {
        let mut sign = Sign::default();
        let hex = format!(
            "\"0x{}{}\"",
            hex::encode([0x02u8; 33]),
            hex::encode([0xabu8; 64])
        );
        assert!(sign.from_json(&hex).is_err());
        assert!(sign.from_json("{}").is_err());
        assert!(sign
            .from_json(&format!(
                "{{\"publickey\":\"0x{}\"}}",
                hex::encode([0x02u8; 33])
            ))
            .is_err());
        assert!(sign
            .from_json(&format!(
                "{{\"signature\":\"0x{}\"}}",
                hex::encode([0xabu8; 64])
            ))
            .is_err());
        assert!(sign
            .from_json(&format!(
                "{{\"publickey\":\"0x{}\",\"signature\":\"0x{}\",\"junk\":1}}",
                hex::encode([0x02u8; 33]),
                hex::encode([0xabu8; 64])
            ))
            .is_err());

        sign.from_json(&sample_sign_json()).unwrap();
        assert_eq!(sign, sample_sign());
    }

    #[test]
    fn sign_json_b64_follows_fixed_formatter() {
        use base64::prelude::*;

        let sign = sample_sign();
        let fmt = JSONFormater {
            binary: JSONBinaryFormat::Base64,
            ..Default::default()
        };
        let json = sign.to_json_fmt(&fmt);
        let pk = format!("b64:{}", BASE64_STANDARD.encode([0x02u8; 33]));
        let sig = format!("b64:{}", BASE64_STANDARD.encode([0xabu8; 64]));
        assert_eq!(
            json,
            format!("{{\"publickey\":\"{pk}\",\"signature\":\"{sig}\"}}")
        );

        let mut back = Sign::default();
        back.from_json(&json).unwrap();
        assert_eq!(back, sign);
    }

    #[test]
    fn address_json_accepts_hex_and_readable_forms() {
        let addr = Address::from([0u8; Address::SIZE]);
        let readable = format!("\"{}\"", addr.to_readable());
        let hex = format!("\"0x{}\"", hex::encode(addr.as_bytes()));

        let mut back = Address::default();
        back.from_json(&readable).unwrap();
        assert_eq!(back, addr);
        back.from_json(&hex).unwrap();
        assert_eq!(back, addr);
        back.from_json(&hex.replace("0x", "0X")).unwrap();
        assert_eq!(back, addr);

        // Wrong length and invalid hex are rejected.
        assert!(back
            .from_json(&format!("\"0x{}\"", hex::encode([0u8; 20])))
            .is_err());
        assert!(back.from_json("\"0xzz\"").is_err());
        // Unsupported version byte is rejected like the readable path.
        let mut raw = [0u8; Address::SIZE];
        raw[0] = 0x09;
        assert!(back
            .from_json(&format!("\"0x{}\"", hex::encode(raw)))
            .is_err());
    }

    #[test]
    fn diamond_name_json_rejects_wire_hex() {
        let mut name = DiamondName::default();
        assert!(name.from_json("\"0x575459554941\"").is_err());
        name.from_json("\"WTYUIA\"").unwrap();
        assert_eq!(name.to_readable(), "WTYUIA");
    }

    #[test]
    fn diamond_name_list_json_matches_old_csv_string() {
        let a = DiamondName::from_readable("WTYUIA").unwrap();
        let b = DiamondName::from_readable("HYXYHY").unwrap();
        let list = DiamondNameListMax200::from(vec![a, b]).unwrap();
        assert_eq!(list.to_json(), "\"WTYUIA,HYXYHY\"");

        let mut parsed = DiamondNameListMax200::default();
        parsed.from_json("\"WTYUIA,HYXYHY\"").unwrap();
        assert_eq!(parsed, list);
        parsed.from_json("\"WTYUIAHYXYHY\"").unwrap();
        assert_eq!(parsed, list);
        parsed.from_json("[\"WTYUIA\",\"HYXYHY\"]").unwrap();
        assert_eq!(parsed, list);

        assert!(parsed.from_json("[]").is_err());
        assert!(parsed.from_json("[\"WTYUIA\",\"WTYUIA\"]").is_err());

        let wide = DiamondNameListMax60000::from(vec![a, b]).unwrap();
        assert_eq!(wide.to_json(), "\"WTYUIA,HYXYHY\"");
        let mut wide_parsed = DiamondNameListMax60000::default();
        wide_parsed.from_json("\"WTYUIA,HYXYHY\"").unwrap();
        assert_eq!(wide_parsed, wide);

        let addrs = AddressW1::from(vec![Address::default()]).unwrap();
        assert!(addrs.to_json().starts_with('['));
    }

    #[test]
    fn diamond_name_list_json_csv_option() {
        let a = DiamondName::from_readable("WTYUIA").unwrap();
        let b = DiamondName::from_readable("HYXYHY").unwrap();
        let list = DiamondNameListMax200::from(vec![a, b]).unwrap();

        assert_eq!(list.to_json(), "\"WTYUIA,HYXYHY\"");
        let no_csv = JSONFormater {
            diamond_list_csv: false,
            ..Default::default()
        };
        assert_eq!(list.to_json_fmt(&no_csv), "\"WTYUIAHYXYHY\"");
        // The concatenated output is still accepted on input.
        let mut back = DiamondNameListMax200::default();
        back.from_json("\"WTYUIAHYXYHY\"").unwrap();
        assert_eq!(back, list);
    }
}
