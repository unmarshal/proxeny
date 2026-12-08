use std::collections::BTreeSet;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use serde::Serialize;
use serde_json::{Value, json};

use super::{
    Rejection,
    crypto::{RSA_SUITE, canonical_decimal, decimal_less_than, hash_value},
};

pub const PROFILE: &str = "epoch-derived-v1";
pub const MAX_LEAVES: usize = 5000;
pub const MAX_ENTRIES: usize = 10000;
pub const FIELD: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

#[derive(Clone, Debug, Serialize)]
pub struct Epoch {
    pub epoch: i64,
    pub spki: String,
    pub key_id: String,
    pub opens: i64,
    pub closes: i64,
    pub fingerprint: String,
}

pub struct Commitment<'a> {
    decimal: &'a str,
    field: Fr,
}

impl<'a> Commitment<'a> {
    pub fn parse(value: &'a str) -> Result<Self, Rejection> {
        if value == "0" || !decimal_less_than(value, FIELD) {
            return Err(Rejection::bad("Invalid commitment"));
        }
        let field = value
            .parse()
            .map_err(|_| Rejection::bad("Invalid commitment"))?;
        Ok(Self {
            decimal: value,
            field,
        })
    }

    pub const fn as_str(&self) -> &'a str {
        self.decimal
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryEntryKind {
    Mint,
    Append,
}

impl HistoryEntryKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::Append => "append",
        }
    }

    fn parse(value: &Value) -> Result<Self, Rejection> {
        match value.as_str() {
            Some("mint") => Ok(Self::Mint),
            Some("append") => Ok(Self::Append),
            _ => Err(Rejection::bad("Invalid history state transition")),
        }
    }
}

pub fn deployment_manifest(d: &str, key: &str) -> Value {
    json!([
        "introducer-manifest-v1",
        d,
        "introducer-identity-tree-v1",
        key
    ])
}

pub fn epoch_manifest(d: &str, key: &str, epoch: &Epoch) -> Value {
    json!([
        "epoch-manifest-v2",
        d,
        epoch.epoch.to_string(),
        PROFILE,
        key,
        RSA_SUITE,
        epoch.key_id,
        epoch.opens.to_string(),
        epoch.closes.to_string()
    ])
}

pub fn roster_payload(fingerprint: &str, active: Option<i64>, epochs: &[Epoch]) -> Value {
    let fingerprints: Vec<_> = epochs.iter().map(|e| &e.fingerprint).collect();
    json!([
        "proxeny-epoch-roster-v1",
        fingerprint,
        active.unwrap_or(0).to_string(),
        fingerprints
    ])
}

pub fn pq_deployment_manifest(d: &str, key: &str, mldsa_key: &str) -> Value {
    json!([
        "introducer-manifest-pq-v1",
        d,
        "introducer-identity-tree-v1",
        key,
        mldsa_key
    ])
}

pub fn pq_key_binding_payload(d: &str, fingerprint: &str, pq_fingerprint: &str) -> Value {
    json!(["proxeny-pq-key-binding-v1", d, fingerprint, pq_fingerprint])
}

pub fn pq_roster_payload(
    fingerprint: &str,
    pq_fingerprint: &str,
    active: Option<i64>,
    posting_policy: &str,
    epochs: &[Epoch],
) -> Value {
    let fingerprints: Vec<_> = epochs.iter().map(|e| &e.fingerprint).collect();
    json!([
        "proxeny-epoch-roster-pq-v1",
        fingerprint,
        pq_fingerprint,
        active.unwrap_or(0).to_string(),
        posting_policy,
        fingerprints
    ])
}

pub fn pq_checkpoint_payload(mldsa_pubkey_hash: &str, checkpoint: &Value) -> Value {
    json!([
        "proxeny-checkpoint-mldsa65-v1",
        mldsa_pubkey_hash,
        checkpoint
    ])
}

#[derive(Clone)]
pub struct History {
    head: String,
    length: usize,
    minted: usize,
    members: Vec<String>,
    peaks: Vec<Option<Fr>>,
    seen: BTreeSet<String>,
}

impl History {
    pub fn new(fingerprint: &str) -> Self {
        Self {
            head: hash_value(&json!(["epoch-genesis-v2", fingerprint])),
            length: 0,
            minted: 0,
            members: Vec::new(),
            peaks: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    pub const fn length(&self) -> usize {
        self.length
    }

    pub const fn minted(&self) -> usize {
        self.minted
    }

    pub fn members(&self) -> &[String] {
        &self.members
    }

    pub fn root(&self) -> String {
        root(&self.peaks)
    }

    fn plan_append<'a>(
        &self,
        batch: impl IntoIterator<Item = Result<&'a str, Rejection>>,
    ) -> Result<Append<'a>, Rejection> {
        let mut peaks = self.peaks.clone();
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        for leaf in batch {
            let leaf = leaf?;
            let mut branch = Commitment::parse(leaf)?.field;
            if self.seen.contains(leaf) || !seen.insert(leaf) {
                return Err(Rejection::bad("Duplicate commitment in history"));
            }
            members.push(leaf);
            // A full subtree combines with its left sibling. Unpaired subtrees
            // are promoted unchanged when assembling the public root.
            let mut level = 0;
            while let Some(peak) = peaks.get_mut(level) {
                match peak.take() {
                    Some(left) => branch = crate::v2::poseidon::poseidon_hash2(left, branch),
                    None => {
                        *peak = Some(branch);
                        break;
                    }
                }
                level += 1;
            }
            if level == peaks.len() {
                peaks.push(Some(branch));
            }
        }
        Ok(Append { peaks, members })
    }

    pub fn checkpoint(&self, d: &str, fingerprint: &str) -> Value {
        let count = self.members.len().to_string();
        json!([
            "epoch-checkpoint-v2",
            fingerprint,
            d,
            PROFILE,
            self.length.to_string(),
            self.head,
            self.root(),
            count,
            self.minted.to_string(),
            count
        ])
    }

    pub fn entry(
        &self,
        d: &str,
        fingerprint: &str,
        kind: HistoryEntryKind,
        batch: &[String],
        minted: usize,
    ) -> Result<Value, Rejection> {
        let append = self.plan_append(batch.iter().map(|leaf| Ok(leaf.as_str())))?;
        let count = (self.members.len() + append.members.len()).to_string();
        Ok(json!([
            "epoch-entry-v2",
            fingerprint,
            d,
            PROFILE,
            (self.length + 1).to_string(),
            self.head,
            kind.as_str(),
            batch,
            minted.to_string(),
            count,
            count,
            root(&append.peaks)
        ]))
    }

    pub fn apply(&mut self, d: &str, fingerprint: &str, entry: &Value) -> Result<(), Rejection> {
        let Some(fields) = entry.as_array().filter(|fields| fields.len() == 12) else {
            return Err(Rejection::bad("Invalid history entry shape"));
        };
        if fields[..4]
            != [
                json!("epoch-entry-v2"),
                json!(fingerprint),
                json!(d),
                json!(PROFILE),
            ]
        {
            return Err(Rejection::bad("History entry binding mismatch"));
        }
        let sequence = (self.length + 1).to_string();
        if fields[4].as_str() != Some(sequence.as_str()) || fields[5] != self.head {
            return Err(Rejection::bad("History entry order mismatch"));
        }
        let batch = fields[7]
            .as_array()
            .ok_or(Rejection::bad("Invalid history batch"))?;
        let minted = count(&fields[8])?;
        let members = count(&fields[10])?;
        if fields[9] != fields[10] || members > minted {
            return Err(Rejection::bad("Invalid history counts"));
        }
        let append = match HistoryEntryKind::parse(&fields[6])? {
            HistoryEntryKind::Mint
                if batch.is_empty() && minted > self.minted && members == self.members.len() =>
            {
                None
            }
            HistoryEntryKind::Append
                if !batch.is_empty()
                    && minted == self.minted
                    && members == self.members.len() + batch.len() =>
            {
                Some(
                    self.plan_append(
                        batch.iter().map(|value| {
                            value.as_str().ok_or(Rejection::bad("Invalid commitment"))
                        }),
                    )?,
                )
            }
            _ => return Err(Rejection::bad("Invalid history state transition")),
        };
        let peaks = append.as_ref().map_or(&self.peaks, |plan| &plan.peaks);
        if fields[11] != root(peaks) {
            return Err(Rejection::bad("History LeanIMT root mismatch"));
        }
        // Only install the batch once the entry's claimed root has been verified.
        if let Some(append) = append {
            self.peaks = append.peaks;
            for leaf in append.members {
                self.seen.insert(leaf.to_owned());
                self.members.push(leaf.to_owned());
            }
        }
        self.minted = minted;
        self.length += 1;
        self.head = hash_value(entry);
        Ok(())
    }
}

struct Append<'a> {
    peaks: Vec<Option<Fr>>,
    members: Vec<&'a str>,
}

fn root(peaks: &[Option<Fr>]) -> String {
    peaks
        .iter()
        .flatten()
        .fold(None, |right, left| {
            Some(right.map_or(*left, |right| {
                crate::v2::poseidon::poseidon_hash2(*left, right)
            }))
        })
        .unwrap_or_default()
        .into_bigint()
        .to_string()
}

fn count(value: &Value) -> Result<usize, Rejection> {
    value
        .as_str()
        .filter(|s| canonical_decimal(s))
        .and_then(|s| s.parse().ok())
        .filter(|count| *count <= MAX_LEAVES)
        .ok_or(Rejection::bad("Invalid history count"))
}

pub fn replay_history(d: &str, fingerprint: &str, log: &[Value]) -> Result<History, Rejection> {
    if log.len() > MAX_ENTRIES {
        return Err(Rejection::bad("Invalid history length"));
    }
    let mut state = History::new(fingerprint);
    for entry in log {
        state.apply(d, fingerprint, entry)?;
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lean_imt_replays_odd_batches_and_matches_semaphore_root() {
        let fixture: Value =
            serde_json::from_str(include_str!("../fixtures/semaphore-16.json")).unwrap();
        let members: Vec<String> = serde_json::from_value(fixture["members"].clone()).unwrap();
        let mut state = History::new("fingerprint");
        assert_eq!(state.root(), "0");
        let mut log = Vec::new();
        for (kind, batch) in [
            (HistoryEntryKind::Mint, &members[..0]),
            (HistoryEntryKind::Append, &members[..3]),
            (HistoryEntryKind::Append, &members[3..]),
        ] {
            let entry = state.entry("alpha", "fingerprint", kind, batch, 5).unwrap();
            state.apply("alpha", "fingerprint", &entry).unwrap();
            log.push(entry);
        }
        assert_eq!(state.root(), fixture["proof"]["merkleTreeRoot"]);
        assert_eq!(state.members, members);
        let replay = replay_history("alpha", "fingerprint", &log).unwrap();
        assert_eq!(
            replay.checkpoint("alpha", "fingerprint"),
            state.checkpoint("alpha", "fingerprint")
        );
        assert!(replay_history("beta", "fingerprint", &log).is_err());
        assert!(
            state
                .entry(
                    "alpha",
                    "fingerprint",
                    HistoryEntryKind::Append,
                    &members[0..1],
                    5
                )
                .is_err()
        );
        let mut prefix = replay_history("alpha", "fingerprint", &log[..2]).unwrap();
        let checkpoint = prefix.checkpoint("alpha", "fingerprint");
        let mut invalid = log[2].clone();
        invalid[11] = json!("1");
        assert!(prefix.apply("alpha", "fingerprint", &invalid).is_err());
        assert_eq!(prefix.checkpoint("alpha", "fingerprint"), checkpoint);
        prefix.apply("alpha", "fingerprint", &log[2]).unwrap();
        assert_eq!(prefix.members(), members);
        for invalid in ["0", "01", "-1", FIELD] {
            assert!(Commitment::parse(invalid).is_err());
        }
    }
}
