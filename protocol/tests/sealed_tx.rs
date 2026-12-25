use std::cell::Cell;

use base::types::{
    sign_hash_for, Transaction, TransactionView, TxBuilder, TxProtocol, TxRef, TxSign,
};
use base::{ActScope, ActionConf, ActionWire};
use field::{Address, Amount, Decode, Encode, Hash, Reader, Uint2};
use protocol::DefaultPreludeTx;
use sys::{Bytes, Rerr, Ret};

thread_local! {
    static ACTION_ENCODINGS: Cell<usize> = const { Cell::new(0) };
    static PRELUDE_DIGESTS: Cell<usize> = const { Cell::new(0) };
}

struct CountedAction(Address);

impl Encode for CountedAction {
    fn size(&self) -> usize {
        Uint2::SIZE + 1 + self.0.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        ACTION_ENCODINGS.set(ACTION_ENCODINGS.get() + 1);
        Uint2::from(Self::KIND).encode_to(out);
        out.push(0);
        self.0.encode_to(out);
    }
}

impl Decode for CountedAction {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut reader = Reader::new(buf);
        let kind: Uint2 = reader.read()?;
        let marker = reader.read_bytes(1)?[0];
        if kind.uint() != Self::KIND || marker > 1 {
            return Err(sys::errf!("invalid counted action"));
        }
        // Both marker values decode to the same action and encode as zero.
        let signer = reader.read()?;
        Ok((Self(signer), reader.used()))
    }
}

impl ActionWire for CountedAction {
    const NAME: &'static str = "counted_action";
}

impl ActionConf for CountedAction {
    const KIND: u16 = 0xF801;
    const SCOPE: ActScope = ActScope::TOP;
    const MIN_TX_TYPE: u8 = 1;

    fn req_sign(&self, _: &[Address]) -> Ret<Vec<Address>> {
        Ok(vec![self.0])
    }
}

#[cfg(feature = "execute")]
impl base::ActionExec for CountedAction {
    fn execute(&self, _: &mut dyn base::Ledger) -> Ret<base::ActOut> {
        Ok(base::ActOut::none())
    }
}

fn signed_tx(ty: u8) -> Transaction<CountedAction, DefaultPreludeTx> {
    let main = sys::Account::create_by_secret_key_value([21; 32]).unwrap();
    let other = sys::Account::create_by_secret_key_value([22; 32]).unwrap();
    let mut builder =
        TxBuilder::standard(ty, Address::from(*main.address()), Amount::zhu(5)).unwrap();
    builder
        .push_action(CountedAction(Address::from(*other.address())))
        .unwrap();
    builder.fill_sign_account(&main).unwrap();
    builder.fill_sign_account(&other).unwrap();
    builder.build()
}

#[test]
fn standard_packages_encode_each_action_once_and_keep_canonical_digests() {
    for ty in 1..=3 {
        let tx = signed_tx(ty);
        let mut wire = tx.encode();
        let hash = tx.hash();
        let hash_with_fee = tx.hash_with_fee();
        let main_digest = sign_hash_for(&tx, &tx.main());
        let other = tx.actions()[0].0;
        let marker = 1
            + tx.timestamp().size()
            + tx.addrlist().unwrap().size()
            + tx.fee().size()
            + 2 * Uint2::SIZE;

        ACTION_ENCODINGS.set(0);
        let assembled = TxRef::from_transaction(tx);
        assert_eq!(ACTION_ENCODINGS.get(), 1);
        assert_eq!(assembled.bytes().as_ref(), wire);

        wire[marker] = 1;
        ACTION_ENCODINGS.set(0);
        let decoded = TxRef::decode(Bytes::from_vec(wire.clone())).unwrap();
        assert_eq!(ACTION_ENCODINGS.get(), 1);
        assert_eq!(decoded.bytes().as_ref(), wire);

        ACTION_ENCODINGS.set(0);
        for tx in [assembled, decoded] {
            let TransactionView::Standard(view) = tx.transaction_view() else {
                panic!("expected a standard transaction");
            };
            assert_eq!(view.hash(), hash);
            assert_eq!(view.hash_with_fee(), hash_with_fee);
            assert_eq!(tx.sign_hash_for(&tx.tx().main()), main_digest);
            assert_eq!(view.sign_hash_for(&other), hash);
            view.verify_signature().unwrap();
        }
        assert_eq!(ACTION_ENCODINGS.get(), 0);
    }
}

#[cfg(feature = "execute")]
#[test]
fn sealed_standard_execution_uses_cached_digests() {
    use base::context::TestContext;
    use protocol::exec::{execute_sealed_standard_with_rules, tx_height_of, RejectDuplicateTxs};

    let tx = TxRef::from_transaction(signed_tx(2));
    let TransactionView::Standard(view) = tx.transaction_view() else {
        panic!("expected a standard transaction");
    };
    let mut ctx = TestContext::new();
    ctx.params.put(protocol::ProtocolParams::default()).unwrap();
    ctx.env.height = 1;
    ctx.env.tx.ty = view.tx().ty();
    ctx.env.tx.main = view.tx().main();
    ctx.env.tx.addrs = view.tx().addrs();
    ctx.env.tx.fee = view.tx().fee().clone();
    ctx.sign = view.tx().signs().first().cloned();
    let main = ctx.env.tx.main;
    base::corestate::hac_add(ctx.layer(), &main, &Amount::zhu(50)).unwrap();

    ACTION_ENCODINGS.set(0);
    execute_sealed_standard_with_rules(
        view,
        &mut ctx.session(),
        &RejectDuplicateTxs,
        Some(1),
    )
    .unwrap();
    assert_eq!(ACTION_ENCODINGS.get(), 0);
    assert_eq!(tx_height_of(&mut ctx, &tx.hash()).unwrap(), Some(1));
}

struct CustomPrelude;

impl Encode for CustomPrelude {
    fn size(&self) -> usize {
        1
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(0);
    }
}

impl Decode for CustomPrelude {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        if buf.first() == Some(&0) {
            return Ok((Self, 1));
        }
        Err(sys::errf!("invalid custom prelude"))
    }
}

impl TxProtocol for CustomPrelude {
    type Action = CountedAction;

    fn ty(&self) -> u8 {
        0
    }
    fn main(&self) -> Address {
        Address::default()
    }
    fn fee(&self) -> &Amount {
        Amount::zero_ref()
    }
}

impl TxSign for CustomPrelude {
    fn hash(&self) -> Hash {
        PRELUDE_DIGESTS.set(PRELUDE_DIGESTS.get() + 1);
        Hash::from([11; 32])
    }
    fn hash_with_fee(&self) -> Hash {
        PRELUDE_DIGESTS.set(PRELUDE_DIGESTS.get() + 1);
        Hash::from([22; 32])
    }
    fn verify_signature(&self) -> Rerr {
        Err(sys::errf!("custom prelude verifier"))
    }
}

#[test]
fn prelude_signing_preserves_distinct_custom_digests() {
    PRELUDE_DIGESTS.set(0);
    let tx: TxRef<CountedAction, _> = TxRef::from_transaction(Transaction::Prelude(CustomPrelude));
    assert_eq!(tx.sign_hash_for(&tx.tx().main()), Hash::from([22; 32]));
    let other = Address::from([1; 21]);
    assert_eq!(tx.sign_hash_for(&other), Hash::from([11; 32]));
    assert_eq!(PRELUDE_DIGESTS.get(), 2);
    let TransactionView::Prelude(prelude) = tx.transaction_view() else {
        panic!("expected a prelude transaction");
    };
    assert_eq!(
        prelude.verify_signature().unwrap_err().msg,
        "custom prelude verifier"
    );
}
