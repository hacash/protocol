//! JSON mapping for cell IDs and their typed payloads.

use super::TexCell;
use field::{AddrOrPtr, AssetAmt, BlockHeight, DiamondNameListMax200, Fold64, Uint4};
use sys::{codes, Ret};

impl field::ToJSON for TexCell {
    fn to_json_fmt(&self, fmt: &field::JSONFormater) -> String {
        let mut json = format!("{{\"cellid\":{}", self.cell_id());
        macro_rules! push {
            ($name:literal, $v:expr) => {{
                let v = $v;
                json.push_str(&format!(",\"{}\":", $name));
                json.push_str(&field::ToJSON::to_json_fmt(&v, fmt));
            }};
        }
        macro_rules! push_raw {
            ($name:literal, $raw:expr) => {{
                json.push_str(&format!(",\"{}\":{}", $name, $raw));
            }};
        }
        match self {
            TexCell::ZhuPay { haczhu } => push!("haczhu", *haczhu),
            TexCell::ZhuGet { haczhu } => push!("haczhu", *haczhu),
            TexCell::SatPay { satnum } => push!("satnum", *satnum),
            TexCell::SatGet { satnum } => push!("satnum", *satnum),
            TexCell::DiaPay { diamonds } => push!("diamonds", diamonds.clone()),
            TexCell::DiaGet { dianum } => push_raw!("dianum", dianum),
            TexCell::AssetPay { asset } => push!("asset", asset.clone()),
            TexCell::AssetGet { asset } => push!("asset", asset.clone()),
            TexCell::CondZhuAtMost { haczhu } => push!("haczhu", *haczhu),
            TexCell::CondZhuAtLeast { haczhu } => push!("haczhu", *haczhu),
            TexCell::CondZhuEq { haczhu } => push!("haczhu", *haczhu),
            TexCell::CondSatAtMost { satoshi } => push!("satoshi", *satoshi),
            TexCell::CondSatAtLeast { satoshi } => push!("satoshi", *satoshi),
            TexCell::CondSatEq { satoshi } => push!("satoshi", *satoshi),
            TexCell::CondDiaActualAtMost { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaActualAtLeast { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaActualEq { diamond } => push!("diamond", *diamond),
            TexCell::CondAssetAtMost { asset } => push!("asset", asset.clone()),
            TexCell::CondAssetAtLeast { asset } => push!("asset", asset.clone()),
            TexCell::CondAssetEq { asset } => push!("asset", asset.clone()),
            TexCell::CondHeightAtMost { height } => push!("height", *height),
            TexCell::CondHeightAtLeast { height } => push!("height", *height),
            TexCell::CondChainIdEq { chainid } => push!("chainid", *chainid),
            TexCell::CondDiaProjectedAtMost { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaProjectedAtLeast { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaProjectedEq { diamond } => push!("diamond", *diamond),
            TexCell::DirectedZhuPay { to, haczhu } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("haczhu", *haczhu);
            }
            TexCell::DirectedZhuGet { from, haczhu } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("haczhu", *haczhu);
            }
            TexCell::DirectedSatPay { to, satnum } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("satnum", *satnum);
            }
            TexCell::DirectedSatGet { from, satnum } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("satnum", *satnum);
            }
            TexCell::DirectedDiaPay { to, diamonds } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("diamonds", diamonds.clone());
            }
            TexCell::DirectedDiaGet { from, diamonds } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("diamonds", diamonds.clone());
            }
            TexCell::DirectedAssetPay { to, asset } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("asset", asset.clone());
            }
            TexCell::DirectedAssetGet { from, asset } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("asset", asset.clone());
            }
        }
        json.push('}');
        json
    }
}

impl field::FromJSON<chain_policy::DecodeContext<'_>> for TexCell {
    fn from_json(&mut self, json: &str, ctx: chain_policy::DecodeContext) -> Ret<()> {
        let entries = field::json_object_entries(json)?;
        let field_count = entries.len();
        let mut cellid: Option<u8> = None;
        let mut haczhu: Option<Fold64> = None;
        let mut satnum: Option<Fold64> = None;
        let mut satoshi: Option<Fold64> = None;
        let mut diamond: Option<Fold64> = None;
        let mut diamonds: Option<DiamondNameListMax200> = None;
        let mut dianum: Option<u32> = None;
        let mut asset: Option<AssetAmt> = None;
        let mut height: Option<BlockHeight> = None;
        let mut chainid: Option<Uint4> = None;
        let mut to: Option<AddrOrPtr> = None;
        let mut from: Option<AddrOrPtr> = None;
        for (key, value) in entries {
            macro_rules! load {
                ($slot:ident, $raw:expr, $ty:ty) => {{
                    let mut v = <$ty as ::core::default::Default>::default();
                    <$ty as field::FromJSON<chain_policy::DecodeContext<'_>>>::from_json(
                        &mut v, $raw, ctx,
                    )?;
                    $slot = ::core::option::Option::Some(v);
                }};
            }
            match key {
                "cellid" => {
                    let raw = field::json_expect_uint_text(value)?;
                    cellid = Some(raw.parse::<u8>().map_err(|_| {
                        sys::errc(codes::INVALID_FORMAT, "TexCell cellid out of range")
                    })?);
                }
                "dianum" => {
                    let raw = field::json_expect_uint_text(value)?;
                    dianum = Some(raw.parse::<u32>().map_err(|_| {
                        sys::errc(codes::INVALID_FORMAT, "TexCell dianum out of range")
                    })?);
                }
                "haczhu" => load!(haczhu, value, Fold64),
                "satnum" => load!(satnum, value, Fold64),
                "satoshi" => load!(satoshi, value, Fold64),
                "diamond" => load!(diamond, value, Fold64),
                "diamonds" => load!(diamonds, value, DiamondNameListMax200),
                "asset" => load!(asset, value, AssetAmt),
                "height" => load!(height, value, BlockHeight),
                "chainid" => load!(chainid, value, Uint4),
                "to" => load!(to, value, AddrOrPtr),
                "from" => load!(from, value, AddrOrPtr),
                other => {
                    return Err(sys::errc(
                        codes::INVALID_FORMAT,
                        format!("TEX cell JSON field {} is unknown", other),
                    ))
                }
            }
        }
        let cellid = cellid
            .ok_or_else(|| sys::errc(codes::INVALID_FORMAT, "TEX cell JSON missing cellid"))?;
        macro_rules! need {
            ($slot:expr, $name:literal) => {
                $slot.ok_or_else(|| {
                    sys::errc(
                        codes::INVALID_FORMAT,
                        format!("TEX cell {} JSON missing {}", cellid, $name),
                    )
                })?
            };
        }
        let cell = match cellid {
            1 => TexCell::ZhuPay {
                haczhu: need!(haczhu, "haczhu"),
            },
            2 => TexCell::ZhuGet {
                haczhu: need!(haczhu, "haczhu"),
            },
            3 => TexCell::SatPay {
                satnum: need!(satnum, "satnum"),
            },
            4 => TexCell::SatGet {
                satnum: need!(satnum, "satnum"),
            },
            5 => TexCell::DiaPay {
                diamonds: need!(diamonds, "diamonds"),
            },
            6 => TexCell::DiaGet {
                dianum: need!(dianum, "dianum"),
            },
            7 => TexCell::AssetPay {
                asset: need!(asset, "asset"),
            },
            8 => TexCell::AssetGet {
                asset: need!(asset, "asset"),
            },
            11 => TexCell::CondZhuAtMost {
                haczhu: need!(haczhu, "haczhu"),
            },
            12 => TexCell::CondZhuAtLeast {
                haczhu: need!(haczhu, "haczhu"),
            },
            13 => TexCell::CondZhuEq {
                haczhu: need!(haczhu, "haczhu"),
            },
            14 => TexCell::CondSatAtMost {
                satoshi: need!(satoshi, "satoshi"),
            },
            15 => TexCell::CondSatAtLeast {
                satoshi: need!(satoshi, "satoshi"),
            },
            16 => TexCell::CondSatEq {
                satoshi: need!(satoshi, "satoshi"),
            },
            17 => TexCell::CondDiaActualAtMost {
                diamond: need!(diamond, "diamond"),
            },
            18 => TexCell::CondDiaActualAtLeast {
                diamond: need!(diamond, "diamond"),
            },
            19 => TexCell::CondDiaActualEq {
                diamond: need!(diamond, "diamond"),
            },
            20 => TexCell::CondAssetAtMost {
                asset: need!(asset, "asset"),
            },
            21 => TexCell::CondAssetAtLeast {
                asset: need!(asset, "asset"),
            },
            22 => TexCell::CondAssetEq {
                asset: need!(asset, "asset"),
            },
            23 => TexCell::CondHeightAtMost {
                height: need!(height, "height"),
            },
            24 => TexCell::CondHeightAtLeast {
                height: need!(height, "height"),
            },
            25 => TexCell::CondChainIdEq {
                chainid: need!(chainid, "chainid"),
            },
            26 => TexCell::CondDiaProjectedAtMost {
                diamond: need!(diamond, "diamond"),
            },
            27 => TexCell::CondDiaProjectedAtLeast {
                diamond: need!(diamond, "diamond"),
            },
            28 => TexCell::CondDiaProjectedEq {
                diamond: need!(diamond, "diamond"),
            },
            29 => TexCell::DirectedZhuPay {
                to: need!(to, "to"),
                haczhu: need!(haczhu, "haczhu"),
            },
            30 => TexCell::DirectedZhuGet {
                from: need!(from, "from"),
                haczhu: need!(haczhu, "haczhu"),
            },
            31 => TexCell::DirectedSatPay {
                to: need!(to, "to"),
                satnum: need!(satnum, "satnum"),
            },
            32 => TexCell::DirectedSatGet {
                from: need!(from, "from"),
                satnum: need!(satnum, "satnum"),
            },
            33 => TexCell::DirectedDiaPay {
                to: need!(to, "to"),
                diamonds: need!(diamonds, "diamonds"),
            },
            34 => TexCell::DirectedDiaGet {
                from: need!(from, "from"),
                diamonds: need!(diamonds, "diamonds"),
            },
            35 => TexCell::DirectedAssetPay {
                to: need!(to, "to"),
                asset: need!(asset, "asset"),
            },
            36 => TexCell::DirectedAssetGet {
                from: need!(from, "from"),
                asset: need!(asset, "asset"),
            },
            id => {
                return Err(sys::errc(
                    codes::INVALID_FORMAT,
                    format!("cannot find tex cell id '{}'", id),
                ))
            }
        };
        // The match above checked all mandatory names. Reject otherwise valid
        // fields that belong to another cell instead of silently discarding them.
        let expected = if matches!(cellid, 29..=36) { 3 } else { 2 };
        if field_count != expected {
            return Err(sys::errc(
                codes::INVALID_FORMAT,
                format!("unexpected field for TEX cell {cellid}"),
            ));
        }
        *self = cell;
        Ok(())
    }
}
