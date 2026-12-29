//! Binary representation of a single TEX cell.

use super::TexCell;
use field::{Decode, Encode, Reader};
use sys::Ret;

impl Encode for TexCell {
    fn size(&self) -> usize {
        1 + match self {
            TexCell::ZhuPay { haczhu }
            | TexCell::ZhuGet { haczhu }
            | TexCell::SatPay { satnum: haczhu }
            | TexCell::SatGet { satnum: haczhu }
            | TexCell::CondZhuAtMost { haczhu }
            | TexCell::CondZhuAtLeast { haczhu }
            | TexCell::CondZhuEq { haczhu }
            | TexCell::CondSatAtMost { satoshi: haczhu }
            | TexCell::CondSatAtLeast { satoshi: haczhu }
            | TexCell::CondSatEq { satoshi: haczhu }
            | TexCell::CondDiaActualAtMost { diamond: haczhu }
            | TexCell::CondDiaActualAtLeast { diamond: haczhu }
            | TexCell::CondDiaActualEq { diamond: haczhu }
            | TexCell::CondDiaProjectedAtMost { diamond: haczhu }
            | TexCell::CondDiaProjectedAtLeast { diamond: haczhu }
            | TexCell::CondDiaProjectedEq { diamond: haczhu } => haczhu.size(),
            TexCell::DiaPay { diamonds } => diamonds.size(),
            TexCell::DirectedDiaPay { to, diamonds }
            | TexCell::DirectedDiaGet { from: to, diamonds } => to.size() + diamonds.size(),
            TexCell::DiaGet { dianum: _ } => field::Uint3::SIZE,
            TexCell::AssetPay { asset }
            | TexCell::AssetGet { asset }
            | TexCell::CondAssetAtMost { asset }
            | TexCell::CondAssetAtLeast { asset }
            | TexCell::CondAssetEq { asset } => asset.size(),
            TexCell::DirectedAssetPay { to, asset }
            | TexCell::DirectedAssetGet { from: to, asset } => to.size() + asset.size(),
            TexCell::CondHeightAtMost { height } | TexCell::CondHeightAtLeast { height } => {
                height.size()
            }
            TexCell::CondChainIdEq { chainid } => chainid.size(),
            TexCell::DirectedZhuPay { to, haczhu }
            | TexCell::DirectedZhuGet { from: to, haczhu }
            | TexCell::DirectedSatPay { to, satnum: haczhu }
            | TexCell::DirectedSatGet {
                from: to,
                satnum: haczhu,
            } => to.size() + haczhu.size(),
        }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.cell_id());
        match self {
            TexCell::ZhuPay { haczhu }
            | TexCell::ZhuGet { haczhu }
            | TexCell::SatPay { satnum: haczhu }
            | TexCell::SatGet { satnum: haczhu }
            | TexCell::CondZhuAtMost { haczhu }
            | TexCell::CondZhuAtLeast { haczhu }
            | TexCell::CondZhuEq { haczhu }
            | TexCell::CondSatAtMost { satoshi: haczhu }
            | TexCell::CondSatAtLeast { satoshi: haczhu }
            | TexCell::CondSatEq { satoshi: haczhu }
            | TexCell::CondDiaActualAtMost { diamond: haczhu }
            | TexCell::CondDiaActualAtLeast { diamond: haczhu }
            | TexCell::CondDiaActualEq { diamond: haczhu }
            | TexCell::CondDiaProjectedAtMost { diamond: haczhu }
            | TexCell::CondDiaProjectedAtLeast { diamond: haczhu }
            | TexCell::CondDiaProjectedEq { diamond: haczhu } => haczhu.encode_to(out),
            TexCell::DiaPay { diamonds } => diamonds.encode_to(out),
            TexCell::DirectedDiaPay { to, diamonds }
            | TexCell::DirectedDiaGet { from: to, diamonds } => {
                to.encode_to(out);
                diamonds.encode_to(out);
            }
            TexCell::DiaGet { dianum } => field::Uint3::from(*dianum).encode_to(out),
            TexCell::AssetPay { asset }
            | TexCell::AssetGet { asset }
            | TexCell::CondAssetAtMost { asset }
            | TexCell::CondAssetAtLeast { asset }
            | TexCell::CondAssetEq { asset } => asset.encode_to(out),
            TexCell::DirectedAssetPay { to, asset }
            | TexCell::DirectedAssetGet { from: to, asset } => {
                to.encode_to(out);
                asset.encode_to(out);
            }
            TexCell::CondHeightAtMost { height } | TexCell::CondHeightAtLeast { height } => {
                height.encode_to(out)
            }
            TexCell::CondChainIdEq { chainid } => chainid.encode_to(out),
            TexCell::DirectedZhuPay { to, haczhu }
            | TexCell::DirectedZhuGet { from: to, haczhu }
            | TexCell::DirectedSatPay { to, satnum: haczhu }
            | TexCell::DirectedSatGet {
                from: to,
                satnum: haczhu,
            } => {
                to.encode_to(out);
                haczhu.encode_to(out);
            }
        }
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for TexCell {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        match self {
            Self::DirectedZhuPay { to, .. }
            | Self::DirectedZhuGet { from: to, .. }
            | Self::DirectedSatPay { to, .. }
            | Self::DirectedSatGet { from: to, .. }
            | Self::DirectedAssetPay { to, .. }
            | Self::DirectedAssetGet { from: to, .. }
            | Self::DirectedDiaPay { to, .. }
            | Self::DirectedDiaGet { from: to, .. } => to.validate(ctx),
            _ => Ok(()),
        }
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ctx);
        let cid = r.read_bytes(1)?[0];
        let value = match cid {
            1 => TexCell::ZhuPay { haczhu: r.read()? },
            2 => TexCell::ZhuGet { haczhu: r.read()? },
            3 => TexCell::SatPay { satnum: r.read()? },
            4 => TexCell::SatGet { satnum: r.read()? },
            5 => TexCell::DiaPay {
                diamonds: r.read()?,
            },
            6 => TexCell::DiaGet {
                dianum: r.read::<field::Uint3>()?.uint() as u32,
            },
            7 => TexCell::AssetPay { asset: r.read()? },
            8 => TexCell::AssetGet { asset: r.read()? },
            11 => TexCell::CondZhuAtMost { haczhu: r.read()? },
            12 => TexCell::CondZhuAtLeast { haczhu: r.read()? },
            13 => TexCell::CondZhuEq { haczhu: r.read()? },
            14 => TexCell::CondSatAtMost { satoshi: r.read()? },
            15 => TexCell::CondSatAtLeast { satoshi: r.read()? },
            16 => TexCell::CondSatEq { satoshi: r.read()? },
            17 => TexCell::CondDiaActualAtMost { diamond: r.read()? },
            18 => TexCell::CondDiaActualAtLeast { diamond: r.read()? },
            19 => TexCell::CondDiaActualEq { diamond: r.read()? },
            20 => TexCell::CondAssetAtMost { asset: r.read()? },
            21 => TexCell::CondAssetAtLeast { asset: r.read()? },
            22 => TexCell::CondAssetEq { asset: r.read()? },
            23 => TexCell::CondHeightAtMost { height: r.read()? },
            24 => TexCell::CondHeightAtLeast { height: r.read()? },
            25 => TexCell::CondChainIdEq { chainid: r.read()? },
            26 => TexCell::CondDiaProjectedAtMost { diamond: r.read()? },
            27 => TexCell::CondDiaProjectedAtLeast { diamond: r.read()? },
            28 => TexCell::CondDiaProjectedEq { diamond: r.read()? },
            29 => TexCell::DirectedZhuPay {
                to: r.read()?,
                haczhu: r.read()?,
            },
            30 => TexCell::DirectedZhuGet {
                from: r.read()?,
                haczhu: r.read()?,
            },
            31 => TexCell::DirectedSatPay {
                to: r.read()?,
                satnum: r.read()?,
            },
            32 => TexCell::DirectedSatGet {
                from: r.read()?,
                satnum: r.read()?,
            },
            33 => TexCell::DirectedDiaPay {
                to: r.read()?,
                diamonds: r.read()?,
            },
            34 => TexCell::DirectedDiaGet {
                from: r.read()?,
                diamonds: r.read()?,
            },
            35 => TexCell::DirectedAssetPay {
                to: r.read()?,
                asset: r.read()?,
            },
            36 => TexCell::DirectedAssetGet {
                from: r.read()?,
                asset: r.read()?,
            },
            id => return Err(sys::errf!("cannot find tex cell id '{}'", id)),
        };
        Ok((value, r.used()))
    }
}
