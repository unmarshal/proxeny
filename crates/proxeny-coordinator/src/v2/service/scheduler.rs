use super::*;
use proxeny_core::v2::state::EpochLifecycle;

const SEAL_INTERVAL_SECS: u64 = 300;
pub(super) const CHECKPOINT_INTERVAL_SECS: u64 = 15;

#[derive(Debug, PartialEq, Eq)]
pub enum SealPlan {
    Wait,
    SealPending,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointPlan {
    Wait,
    SignDirty,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TickPlan {
    pub activate: Option<Epoch>,
    pub enrollments: SealPlan,
    pub checkpoint: CheckpointPlan,
}

// dirty_since is the signature time from which a dirty head's flush deadline runs.
pub fn plan_tick(
    state: &V2ProtocolState,
    has_pending_joins: bool,
    now_secs: u64,
    last_seal_at: Option<u64>,
    dirty_since: Option<u64>,
) -> TickPlan {
    let latest = state.epochs().last_key_value();
    let activate = latest.and_then(|(&epoch, record)| {
        (record.lifecycle == EpochLifecycle::Opened && now_secs >= record.opens_at_secs)
            .then_some(epoch)
    });
    // Boot initializes the cadence clock, including during the first pre-activation lead window.
    let enrollments = if has_pending_joins
        && now_secs.saturating_sub(last_seal_at.unwrap_or(0)) >= SEAL_INTERVAL_SECS
    {
        SealPlan::SealPending
    } else {
        SealPlan::Wait
    };
    let checkpoint =
        if dirty_since.is_some_and(|t| now_secs.saturating_sub(t) >= CHECKPOINT_INTERVAL_SECS) {
            CheckpointPlan::SignDirty
        } else {
            CheckpointPlan::Wait
        };
    TickPlan {
        activate,
        enrollments,
        checkpoint,
    }
}

impl V2Node {
    pub fn run_scheduled_tick(&self) -> Result<()> {
        let mut rt = self.lock();
        rt.expire_handoffs()?;
        let expired_intros = rt.sql(WritePolicy::LocalErasure, |db, state, now| {
            intros::expire_stale_intros(db, state, now)
        })?;
        if expired_intros {
            rt.wal_cleanup.set(WalCleanup::Pending);
        }
        if matches!(rt.wal_cleanup.get(), WalCleanup::Pending) {
            rt.scrub_wal()?;
        }
        if rt.image.freeze != AppendFreeze::Active {
            return Ok(());
        }
        let (pending, last_seal) = rt.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM v2_pending_joins), last_seal_at FROM v2_meta WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let plan = plan_tick(
            &rt.image.state,
            pending,
            (rt.clock)()?,
            last_seal,
            rt.image.dirty_since,
        );
        if let Some(epoch) = plan.activate {
            rt.activate_epoch(epoch, &self.keys)?;
        }
        if plan.enrollments == SealPlan::SealPending {
            // Activation can erase obsolete joins. Select the surviving epochs after it commits.
            let epochs = rt
                .db
                .prepare("SELECT DISTINCT epoch FROM v2_pending_joins ORDER BY epoch")?
                .query_map([], |row| row.get::<_, u64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for epoch in epochs {
                rt.write(WritePolicy::ActiveOnly, &self.keys, |w| {
                    w.seal_pending_enrollments(Epoch::new(epoch)?)
                })?;
            }
        }
        if plan.checkpoint == CheckpointPlan::SignDirty {
            rt.flush_if_due(&self.keys)?;
        }
        Ok(())
    }
}
