use super::*;
use gate::Gate;
use proxeny_core::{
    groth16::signal,
    v2::{
        crypto::{self, verify_ed25519_strict_value},
        groth16::V2Groth16Proof,
        payloads::{
            ModeratedObjectKind, ModerationPayload, PollSealBlob, VoteRecord,
            quantize_timestamp_60s,
        },
        pow::{CallerCredential, PowScope, RouteBodyClass},
        state::poll_vote_statement,
        types::{Bn254Scalar, PersonaSlot},
    },
};
use serde_json::json;
use std::collections::HashSet;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContentKind {
    BoardPost,
    BoardComment,
    Response,
    Mailbox,
    Poll,
}

impl ContentKind {
    const fn table(self) -> &'static str {
        match self {
            Self::BoardPost => "v2_board_posts",
            Self::BoardComment => "v2_board_comments",
            Self::Response => "v2_responses",
            Self::Mailbox => "v2_mailbox",
            Self::Poll => "v2_polls",
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::BoardPost => "post",
            Self::BoardComment => "comment",
            Self::Response => "response",
            Self::Mailbox => "mailbox",
            Self::Poll => "poll",
        }
    }

    const fn moderated_kind(self) -> Option<ModeratedObjectKind> {
        match self {
            Self::BoardPost => Some(ModeratedObjectKind::Post),
            Self::BoardComment => Some(ModeratedObjectKind::Comment),
            Self::Poll => Some(ModeratedObjectKind::Poll),
            Self::Mailbox | Self::Response => None,
        }
    }

    pub(super) const fn allows_anonymous(self) -> bool {
        matches!(self, Self::BoardPost | Self::Response)
    }
}

mod close;
pub(super) use close::erase_past_poll_authors;
mod proof;
mod read;
pub(super) use read::{entries_range, item_lengths};
mod submission;
mod votes;
mod write;

use proof::{membership, verify_anonymous_content, verify_content};
pub use submission::{
    AnonymousContentSubmission, ContentSubmission, MAX_ANON_CONTENT_SLOTS,
    MAX_NAMED_CONTENT_WRITES_PER_CLAIM, MAX_POLLS_PER_PERSONA_PER_EPOCH, SubmissionRoute,
};
