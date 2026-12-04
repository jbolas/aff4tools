//! Recalculate a container's hash digests and compare them with recorded values.
//!
//! This is README feature 1. Everything below returns a [`VerificationReport`];
//! nothing here decides an exit code, prints, or stops at the first failure —
//! a report that hid checks after a mismatch would be worse than no report.
//!
//! # A mismatch is not an error
//!
//! [`Outcome::Mismatch`] is a *successful* verification with a negative result.
//! [`Error`] is reserved for containers that could not be read at all. pyaff4's
//! listener raises on mismatch, which conflates the two; here the distinction
//! reaches the exit code, so a script can tell "the evidence does not match" (8)
//! from "the container is damaged" (5).
//!
//! # What AFF4 actually protects an image with
//!
//! Not one digest. A `DiskImage` in the corpus carries only
//! `blockMapHashSHA512`, which sits at the root of a Merkle-style tree:
//!
//! ```text
//! per-chunk MD5/SHA1  ->  .blockHash.md5 / .blockHash.sha1 segments
//!                     ->  H of each segment           (blockHashesHash)
//!         map, idx, [mapPath] segments
//!                     ->  H of each                   (mapPointHash, …)
//!                     ->  blockMapHash = H(those digests concatenated)
//! ```
//!
//! H is SHA-512 or SHA-256 (v1.0a §6.2), named by the recorded datatype and
//! the same at every level. The corpus uses SHA-512 throughout.
//!
//! Every construction here was derived and verified byte-for-byte against
//! `Base-Linear.aff4`. Two details a
//! plausible guess gets wrong: `mapHash` concatenates segment **bytes** while
//! `blockMapHash` concatenates raw **digests**, and `mapPathHash` is a fourth
//! input to `blockMapHash` whose omission yields a clean-looking wrong answer.
//! The converse holds too: v1.0a §6.2 brackets the `mapPathHash` term and
//! v1.0a §6.3 makes `mapPath` optional, so a map recording no `mapPathHash`
//! contributes no term for it. Evimetry 3.2.6 writes that form.
//!
//! # The linear bitstream hash
//!
//! `aff4:hash` on an `ImageStream` covers the *stored* bytes only — described
//! runs are deliberately excluded, in the AFF4 authors' own terms. So verifying
//! it is not the same as verifying the image, and the report says which is
//! which rather than letting one imply the other.

use std::path::PathBuf;

use crate::arn::{Arn, NameMapping};
use crate::error::{Locus, Result};
use crate::hash::{Digest, MultiHasher, digest_of, is_computable};
use crate::image::Image;
use crate::lexicon::Lexicon;
use crate::map::{IDX_SEGMENT, MAP_PATH_SEGMENT, MAP_SEGMENT, ReadAccounting};
use crate::model::{HashAlgorithm, ObjectRole, StoredHash};
use crate::rdf::Graph;
use crate::stream::ImageStream;
use crate::zip::Volume;
use crate::zip_volume_set::PRIMARY;

/// The suffix of a stream's per-chunk hash segment, before the algorithm name.
pub const BLOCK_HASH_SUFFIX: &str = ".blockHash.";

/// Result of a single hash verification.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Outcome {
    /// Recomputed and matching the recorded hash value.
    Match,
    /// Recomputed and **not** matching the recorded hash value.
    Mismatch,
    /// Not recomputed, with the reason stated.
    NotVerifiable {
        /// Why this digest could not be recomputed.
        reason: String,
        /// Whether reading the stored data stopped on an error.
        ///
        /// Both kinds print the same way, but they are not the same finding.
        /// [`Declined::Unreadable`] means reading or decoding the bytes a
        /// digest covers stopped on an error. That names what happened, not
        /// why: damage, a truncated acquisition, and a defect in this reader
        /// all land here, and the error itself says which.
        /// [`Declined::NotSupported`] means this build lacks the capability
        /// and never tried. Only the first can be a statement about the
        /// evidence, so only the first affects the exit code.
        cause: Declined,
    },
}

/// Classify a read failure as a read error or an unsupported capability.
///
/// [`Error::Unsupported`] is this build's limit, never the container's fault:
/// a codec recognised but deliberately not decompressed (raw deflate, Rekall
/// snappy) leaves the evidence perfectly intact. Everything else — a failed
/// ZIP checksum, a chunk that will not decode, an I/O error — means reading
/// the bytes a digest covers stopped on an error. The classification does not
/// claim the evidence is damaged; the error text carries the cause.
fn classify_read_failure(error: &crate::error::Error) -> Declined {
    match error {
        crate::error::Error::Unsupported { .. } => Declined::NotSupported,
        _ => Declined::Unreadable,
    }
}

/// Why a recorded digest was not recomputed.
///
/// Kept separate from the human-readable reason because an exit code must not
/// be derived by matching on prose: the wording is reviewed and edited, and a
/// classification that changed when a sentence was reworded would be a defect
/// waiting to happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Declined {
    /// A read was attempted and stopped on an error other than
    /// [`Error::Unsupported`](crate::error::Error::Unsupported): a member
    /// that is missing or fails its checksum, an index or chunk that will not
    /// decode, a stream that delivers less than its `aff4:size`, an I/O
    /// error. This names what happened, not why; the error carries the cause.
    ///
    /// Metadata that does not describe the data well enough to read it lands
    /// here too when it surfaces as a read error: a stream declaring no
    /// `aff4:size` fails to open, and its digests are counted here.
    ///
    /// Gaps the verifier recognizes *before* reading are declined instead,
    /// as [`Declined::NotSupported`]: a map whose segments are stored in
    /// another volume, or an image whose map cannot be resolved.
    Unreadable,
    /// The container is intact; this build cannot compute the digest, or the
    /// value's input is not defined well enough to recompute. A statement
    /// about the tool, never about the evidence.
    NotSupported,
}

impl Outcome {
    /// Whether this outcome is a mismatch.
    #[must_use]
    pub fn is_mismatch(&self) -> bool {
        matches!(self, Self::Mismatch)
    }

    /// Whether a digest was actually recomputed and compared.
    #[must_use]
    pub fn was_checked(&self) -> bool {
        matches!(self, Self::Match | Self::Mismatch)
    }
}

/// What a digest is a digest *of*.
///
/// The distinction an examiner needs: a matching `aff4:hash` on an `ImageStream`
/// says the stored bytes are intact, which is not the same claim as the image
/// being intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Coverage {
    /// The stored bytes of an `ImageStream`, excluding described runs.
    StoredStream,
    /// Every byte of the image as an examiner would see it, described runs included.
    WholeImage,
    /// The bytes of one segment, e.g. `map` or `idx`.
    Segment,
    /// A construction over other digests rather than over evidence bytes.
    Composite,
    /// One chunk of a stream, against its recorded per-chunk digest.
    Block,
    /// A recorded digest whose input this build has not identified.
    Unidentified,
}

impl Coverage {
    /// A short phrase for a report.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::StoredStream => "the stream's stored bytes",
            Self::WholeImage => "the whole image, stored and described",
            Self::Segment => "one segment's bytes",
            Self::Composite => "a construction over other digests",
            Self::Block => "one chunk",
            Self::Unidentified => "an input aff4tools has not identified",
        }
    }
}

/// One digest, recomputed and compared.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HashCheck {
    /// The object the digest belongs to.
    pub subject: Arn,
    /// What kind of object that is.
    pub role: ObjectRole,
    /// The predicate the digest was recorded under, e.g. `hash`, `mapHash`.
    pub predicate: String,
    /// The algorithm named by the recorded digest's datatype.
    pub algorithm: HashAlgorithm,
    /// What the digest covers.
    pub coverage: Coverage,
    /// The digest the container recorded, at full length.
    pub expected: String,
    /// The digest recomputed here, at full length, or empty if not recomputed.
    pub actual: String,
    /// The conclusion.
    pub outcome: Outcome,
    /// How many digests this one check covers, when it covers many.
    ///
    /// A [`Coverage::Block`] check compares a whole sequence of per-chunk
    /// digests — hundreds of thousands on a large container — as a single
    /// check. Carried as a number rather than left inside `expected`'s text so
    /// a summary can total the work without parsing prose. `None` for a check
    /// over one recorded value.
    pub digests_covered: Option<usize>,
}

impl HashCheck {
    /// Build a check by comparing a computed digest against a recorded one.
    fn compared(
        subject: &Arn,
        role: ObjectRole,
        stored: &StoredHash,
        coverage: Coverage,
        computed: &Digest,
    ) -> Self {
        Self {
            subject: subject.clone(),
            role,
            predicate: stored.predicate.clone(),
            algorithm: stored.algorithm.clone(),
            coverage,
            expected: stored.hex.clone(),
            actual: computed.hex().to_owned(),
            outcome: if computed.matches(stored) {
                Outcome::Match
            } else {
                Outcome::Mismatch
            },
            digests_covered: None,
        }
    }

    /// Build a check that was not run because this build cannot run it.
    ///
    /// For a digest whose input is undefined or whose algorithm is unsupported
    /// — never for evidence that could not be read. Use
    /// [`HashCheck::unreadable`] for that.
    fn declined(
        subject: &Arn,
        role: ObjectRole,
        stored: &StoredHash,
        coverage: Coverage,
        reason: impl Into<String>,
    ) -> Self {
        Self::not_recomputed(
            subject,
            role,
            stored,
            coverage,
            reason,
            Declined::NotSupported,
        )
    }

    /// Build a check that was not run because a read failed, classifying the
    /// failure by its error: unsupported capability, or unreadable evidence.
    ///
    /// Prefer this wherever the [`crate::error::Error`] is in hand — deciding
    /// from the error is what keeps a declined codec (this build's limit) from
    /// being reported as damaged evidence.
    fn from_read_error(
        subject: &Arn,
        role: ObjectRole,
        stored: &StoredHash,
        coverage: Coverage,
        reason: impl Into<String>,
        error: &crate::error::Error,
    ) -> Self {
        Self::not_recomputed(
            subject,
            role,
            stored,
            coverage,
            reason,
            classify_read_failure(error),
        )
    }

    /// Build a check that was not run because the evidence could not be read.
    ///
    /// A finding about the container, not about this build: something the
    /// container declares a digest over could not be retrieved.
    fn unreadable(
        subject: &Arn,
        role: ObjectRole,
        stored: &StoredHash,
        coverage: Coverage,
        reason: impl Into<String>,
    ) -> Self {
        Self::not_recomputed(
            subject,
            role,
            stored,
            coverage,
            reason,
            Declined::Unreadable,
        )
    }

    /// Shared construction for both not-recomputed kinds.
    fn not_recomputed(
        subject: &Arn,
        role: ObjectRole,
        stored: &StoredHash,
        coverage: Coverage,
        reason: impl Into<String>,
        cause: Declined,
    ) -> Self {
        Self {
            subject: subject.clone(),
            role,
            predicate: stored.predicate.clone(),
            algorithm: stored.algorithm.clone(),
            coverage,
            expected: stored.hex.clone(),
            actual: String::new(),
            outcome: Outcome::NotVerifiable {
                reason: reason.into(),
                cause,
            },
            digests_covered: None,
        }
    }
}

/// Everything verification concluded about one container.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VerificationReport {
    /// The container's path.
    pub source_path: std::path::PathBuf,
    /// Every check, in the order performed.
    pub checks: Vec<HashCheck>,
    /// The composition of the bytes read, per image verified.
    pub read_accounting: Vec<ImageAccounting>,
    /// Things worth telling the examiner that are not check results — a stream
    /// whose codec is declined, an image whose map could not be resolved.
    pub notes: Vec<String>,
    /// Whether per-chunk block hashes were actually recomputed.
    ///
    /// Recorded explicitly so a report can never imply coverage it doesn't have.
    pub block_hashes_verified: bool,
}

/// How much of one image was stored against described.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ImageAccounting {
    /// The image verified.
    pub image: Arn,
    /// The composition of the image's address space.
    pub accounting: ReadAccounting,
    /// Whether these figures come from an actual traversal.
    ///
    /// `false` means they were derived from the map's entries without reading
    /// the image — accurate about composition, but no claim that the bytes were
    /// produced. A report must not present the two as the same thing.
    pub traversed: bool,
}

impl VerificationReport {
    /// Whether any recomputed digest failed to match.
    #[must_use]
    pub fn has_mismatch(&self) -> bool {
        self.checks.iter().any(|c| c.outcome.is_mismatch())
    }

    /// How many digests were actually recomputed and compared.
    #[must_use]
    pub fn checked_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome.was_checked())
            .count()
    }

    /// How many digests matched.
    #[must_use]
    pub fn match_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Match)
            .count()
    }

    /// How many were recorded but not recomputed.
    #[must_use]
    pub fn not_verifiable_count(&self) -> usize {
        self.checks.len() - self.checked_count()
    }

    /// How many single recorded digest values were recomputed and compared.
    ///
    /// The number an examiner sees in `info`: one per `aff4:hash` (and kin)
    /// recorded in the Turtle. Excludes [`Coverage::Block`] checks, which
    /// compare a sequence of per-chunk digests rather than one recorded value
    /// — counting those here is what made a report of four recorded digests
    /// look inconsistent with six checks.
    #[must_use]
    pub fn recorded_value_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome.was_checked() && c.digests_covered.is_none())
            .count()
    }

    /// How many per-chunk digests were recomputed and compared in total.
    ///
    /// Summed across every [`Coverage::Block`] check, so two algorithms over
    /// the same chunks count twice: each is a digest that was computed and
    /// compared.
    #[must_use]
    pub fn chunk_digest_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome.was_checked())
            .filter_map(|c| c.digests_covered)
            .sum()
    }

    /// How many were not recomputed because reading the stored data stopped
    /// on an error.
    ///
    /// A subset of [`Self::not_verifiable_count`]. The rest are digests this
    /// build cannot compute, which says nothing about the container.
    #[must_use]
    pub fn unreadable_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| {
                matches!(
                    c.outcome,
                    Outcome::NotVerifiable {
                        cause: Declined::Unreadable,
                        ..
                    }
                )
            })
            .count()
    }

    /// Whether reading the bytes any recorded digest covers stopped on an error.
    ///
    /// Distinct from [`Self::has_mismatch`]: a mismatch says the evidence does
    /// not match its digests, this says the question could not be asked. Both
    /// are findings; neither may be reported as a clean verification.
    #[must_use]
    pub fn has_unreadable(&self) -> bool {
        self.unreadable_count() > 0
    }
}

/// Progress line information.
///
/// The library doesn't print to stdout. It emits these, and the caller decides what
/// a user sees. Events are emitted **unthrottled**, once per delivered chunk
/// for [`Progress::Bytes`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Progress<'a> {
    /// Work has begun on an object.
    ObjectStarted {
        /// The object being verified.
        arn: &'a Arn,
        /// What kind of object it is.
        role: &'a ObjectRole,
        /// How many bytes will be read, where that is known in advance.
        total_bytes: Option<u64>,
    },
    /// Bytes have been read for the object in progress.
    Bytes {
        /// The object being verified.
        arn: &'a Arn,
        /// Bytes delivered so far, monotonically increasing.
        done: u64,
        /// The expected total, where known.
        total: Option<u64>,
    },
    /// A bevy has been fully delivered to the digest.
    ///
    /// Reported alongside bytes because the bevy count is a figure an examiner
    /// can check against the container's own structure: `info` states how many
    /// bevies a stream holds, and a run naming the same number has covered all
    /// of it. A byte total alone cannot be checked that way.
    BevyCompleted {
        /// The stream being read.
        arn: &'a Arn,
        /// Bevies delivered so far, in stream order.
        done: u64,
        /// How many the stream declares.
        total: u64,
    },
    /// A digest has been recomputed and compared.
    ///
    /// Emitted as it lands, so a long run can report each result rather than
    /// withholding every one until the end.
    CheckCompleted {
        /// The finished check.
        check: &'a HashCheck,
    },
    /// Work on an object is finished.
    ObjectFinished {
        /// The object just verified.
        arn: &'a Arn,
    },
}

/// Receives [`Progress`] events during verification.
///
/// Blanket-implemented for closures, so a caller can pass one directly.
pub trait ProgressObserver {
    /// Handle one event. Must not panic: it runs inside the read loop.
    fn on(&mut self, event: Progress<'_>);
}

impl<F: FnMut(Progress<'_>)> ProgressObserver for F {
    fn on(&mut self, event: Progress<'_>) {
        self(event);
    }
}

/// A [`ProgressObserver`] that discards everything.
///
/// What [`verify_container`] uses, so callers that do not want progress pay
/// nothing but an empty call.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProgress;

impl ProgressObserver for NoProgress {
    fn on(&mut self, _event: Progress<'_>) {}
}

/// What verification will have to read, computed before it starts.
///
/// Lets a caller warn that a run will take minutes rather than leaving the user
/// to guess. Every figure comes from metadata already parsed, so producing this
/// costs no I/O.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct WorkEstimate {
    /// Bytes that will be decompressed and hashed.
    pub bytes_to_read: u64,
    /// Bytes that will actually come off the disk.
    ///
    /// The stored size of every bevy, which is what the I/O cost is a function
    /// of. On a barely-compressible image this is close to `bytes_to_read`; on
    /// a sparse one it can be a small fraction, and predicting a duration from
    /// the decompressed figure would then be badly wrong.
    pub bytes_on_disk: u64,
    /// How many bevies those bytes span.
    pub bevies: u64,
    /// The codecs involved, for a caller that wants to name them.
    ///
    /// Still collected, deliberately, though the CLI no longer prints it in
    /// the pre-run scope line: a container mixes storage forms, so one list of
    /// chunk codecs described part of the work as though it covered all of it.
    /// It remains in the serialized estimate for a caller that has a use for
    /// the set — a chunk codec is a real property of the bevy-backed streams,
    /// just not a summary of the whole read.
    pub codecs: Vec<String>,
    /// Whether per-chunk block hashes were requested, which adds two digests
    /// per chunk over the same data.
    pub block_hashes: bool,
    /// What will be verified, per stream, in the order the streams are read.
    pub streams: Vec<StreamPlan>,
    /// How the run will be parallelised.
    pub threads: crate::parallel::ThreadPlan,
}

/// What verification will do to one image stream.
///
/// Built before any data is read, so a caller can say up front which digests
/// will be recomputed and which recorded values will go unchecked. A run that
/// silently skips a digest is worse than one that says it will.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StreamPlan {
    /// The stream being read.
    pub arn: Arn,
    /// Decompressed bytes in this stream.
    pub size: u64,
    /// The codec its bevies are compressed with.
    pub codec: String,
    /// Algorithms recomputed over the whole stream, from its `aff4:hash`
    /// values. These are the acquisition hashes.
    pub linear: Vec<HashAlgorithm>,
    /// Recorded digests that will *not* be recomputed, with the reason.
    ///
    /// Named up front rather than discovered in the report, so "verified" is
    /// never read as covering more than it does.
    pub not_recomputed: Vec<(String, String)>,
    /// Per-chunk algorithms that will be checked against block-hash segments.
    ///
    /// Empty when the stream stores none, in which case block hashing adds no
    /// work and no coverage for this stream.
    pub block_hashes: Vec<HashAlgorithm>,
}

impl WorkEstimate {
    /// Whether there is enough work here to be worth warning about.
    ///
    /// One gibibyte is the threshold: below it a run finishes in seconds and a
    /// warning is noise.
    #[must_use]
    pub fn is_substantial(&self) -> bool {
        self.bytes_to_read >= 1024 * 1024 * 1024
    }
}

/// What to verify.
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions {
    /// Recompute every chunk's MD5 and SHA-1 against the block-hash segments.
    /// On by default.
    pub block_hashes: bool,
}

impl Default for VerifyOptions {
    /// Block hashing on; see [`VerifyOptions::block_hashes`].
    fn default() -> Self {
        Self { block_hashes: true }
    }
}

/// Report under construction, plus wherever progress is going.
///
/// Bundled so that pushing a check and announcing it cannot drift apart: every
/// completed check is emitted as it lands, which is what lets a caller show
/// results during a run rather than only at the end.
/// What the container's generation decides, carried together.
///
/// The vocabulary and the ARN-to-segment mapping are both answers to "which
/// document wrote this", and every function that needs one needs the other.
/// Passing them as a pair keeps that fact in the type rather than in five
/// parallel parameter lists.
#[derive(Clone, Copy)]
struct Dialect {
    /// The terms this container's generation uses.
    lexicon: &'static Lexicon,
    /// How its resource names map to stored members.
    mapping: NameMapping,
}

impl Dialect {
    /// What this container's generation decides.
    fn of(container: &crate::container::Container) -> Self {
        Self {
            lexicon: container.lexicon(),
            mapping: container.name_mapping(),
        }
    }
}

struct Session<'o> {
    report: VerificationReport,
    progress: &'o mut dyn ProgressObserver,
}

impl Session<'_> {
    /// Record a finished check and announce it.
    fn push(&mut self, check: HashCheck) {
        self.progress.on(Progress::CheckCompleted { check: &check });
        self.report.checks.push(check);
    }

    /// Record something worth saying that is not a check result.
    fn note(&mut self, note: String) {
        self.report.notes.push(note);
    }
}

/// Verify every image, stream, and map a container describes.
///
/// # Errors
///
/// [`Error::Malformed`] or [`Error::Io`] if the container cannot be read at
/// all. A digest that does not match is **not** an error — it is a
/// [`HashCheck`] with [`Outcome::Mismatch`].
pub fn verify_container(
    container: &mut crate::container::Container,
    options: VerifyOptions,
) -> Result<VerificationReport> {
    verify_container_with_progress(container, options, &mut NoProgress)
}

/// Verify a container, reporting progress as the work proceeds.
///
/// Identical to [`verify_container`] except that `progress` is told what is
/// happening. Use this for anything that might take minutes — a large
/// container is minutes of decompression, and silence is indistinguishable
/// from a hang.
///
/// # Errors
///
/// As [`verify_container`]. A digest that does not match is **not** an error.
pub fn verify_container_with_progress(
    container: &mut crate::container::Container,
    options: VerifyOptions,
    progress: &mut dyn ProgressObserver,
) -> Result<VerificationReport> {
    let path = container.volume().path().to_path_buf();
    let locus = Locus::new(&path);
    let graph = container.graph()?;
    let dialect = Dialect::of(container);
    let Dialect { mapping, .. } = dialect;

    // Every volume's declarations, not just the primary's. In a striped set a
    // sibling's stream records its digests only in the volume holding the data;
    // reading the primary's view alone would skip them silently (decision 35).
    let objects = container.objects_across_volumes()?;

    let mut session = Session {
        report: VerificationReport {
            source_path: path,
            checks: Vec::new(),
            read_accounting: Vec::new(),
            notes: Vec::new(),
            // Set from the checks once the run is over — see the field's docs.
            // Nothing has been hashed yet, so the only honest value here is
            // false.
            block_hashes_verified: false,
        },
        progress,
    };

    // A striped container needs the whole set, since a stream's data and its
    // metadata may live in different files. Single-volume containers — every
    // other case — take the same path with a set of one.
    let striped = container.volumes().len() > 1;

    // Prepare the whole-image digest to ride the stream passes, where the
    // container's shape allows it. `prepare` refuses whenever image order and
    // part order might differ, leaving that image its own traversal.
    let mut fused =
        prepare_fused_image(&objects, container, dialect, &locus, striped, &mut session);

    for object in &objects {
        // A volume's digests cover an image, so they are checked after every
        // image has recorded its own read accounting.
        if matches!(object.role, ObjectRole::Volume) {
            continue;
        }
        let announced = matches!(object.role, ObjectRole::ImageStream) || object.role.is_image();
        if announced {
            session.progress.on(Progress::ObjectStarted {
                arn: &object.arn,
                role: &object.role,
                total_bytes: object.size,
            });
        }

        // The image the fused traversal is computing takes its result from
        // that traversal rather than driving one of its own.
        let owns_fused = fused
            .as_ref()
            .is_some_and(|f| f.arn.as_str() == object.arn.as_str());
        if owns_fused {
            let covered = fused
                .take()
                .is_some_and(|fused| fused.finish(&locus, &mut session));
            if covered {
                // The traversal reported every digest it carried. What it never
                // carries is still owed: `blockMapHash` is a construction over
                // the map's own segments rather than a pass over the address
                // space, and an algorithm this build cannot compute is declined
                // without reading. Both are what `verify_image_in_set` would
                // have done for these hashes.
                for hash in &object.hashes {
                    if hash.algorithm.is_block_map() {
                        verify_striped_block_map_hash(
                            object,
                            container.volumes_mut(),
                            mapping,
                            hash,
                            &mut session,
                        );
                    } else if !is_computable(&hash.algorithm) {
                        session.push(HashCheck::declined(
                            &object.arn,
                            object.role.clone(),
                            hash,
                            Coverage::WholeImage,
                            format!("this build cannot compute {}", hash.algorithm),
                        ));
                    }
                }
            } else {
                // The traversal could not cover the image and reported no
                // digest from it. The ordinary path checks everything this
                // image records — including the two kinds above — so it is
                // taken whole rather than in part, which is also what keeps
                // `blockMapHash` from being checked twice.
                verify_object(
                    object,
                    container,
                    &graph,
                    dialect,
                    &locus,
                    options,
                    striped,
                    None,
                    &mut session,
                );
            }
        } else {
            verify_object(
                object,
                container,
                &graph,
                dialect,
                &locus,
                options,
                striped,
                fused.as_mut(),
                &mut session,
            );
        }

        if announced {
            session
                .progress
                .on(Progress::ObjectFinished { arn: &object.arn });
        }
    }

    verify_after_objects(&objects, container, &graph, dialect, &locus, &mut session);

    Ok(session.report)
}

/// The checks that follow every object's own: volume digests, the metadata
/// integrity hash, and the block-hash coverage flag.
fn verify_after_objects(
    objects: &[crate::model::Aff4Object],
    container: &mut crate::container::Container,
    graph: &Graph,
    dialect: Dialect,
    locus: &Locus,
    session: &mut Session,
) {
    for object in objects
        .iter()
        .filter(|o| matches!(o.role, ObjectRole::Volume) && !o.hashes.is_empty())
    {
        verify_volume_hashes(object, objects, container, graph, dialect, locus, session);
    }

    // AFF4-L v1.0-ALPHA §10.1: the metadata's own integrity hash, checked last
    // because it covers the segment every other check read its expectations
    // from. A mismatch here means the recorded digests themselves are in doubt.
    verify_metadata_hash(container, session);

    // Derived from the work done, not from the option that asked for it. A
    // container storing no block-hash segments produces no Coverage::Block
    // check, so the closing coverage statement cannot claim the leaves were
    // checked when nothing was there to check.
    session.report.block_hashes_verified = session
        .report
        .checks
        .iter()
        .any(|check| check.coverage == Coverage::Block && check.outcome.was_checked());
}

/// Recompute the AFF4-L v1.0-ALPHA §10.1 metadata integrity hash.
///
/// Reads `information.turtle.hashes`, recomputes each digest it records over
/// the metadata segment's bytes, and pushes one check per algorithm. Silent
/// when the container carries no such segment: its absence is a conformance
/// question for `conformance` to report, not an integrity finding.
///
/// A segment that is present but unreadable, or whose digests cover nothing
/// this build can compute, is reported as a declined check rather than passed
/// over — an unchecked digest must never look like a checked one.
fn verify_metadata_hash(container: &mut crate::container::Container, session: &mut Session) {
    let recorded = match container.metadata_hash_bytes() {
        Ok(Some(bytes)) => bytes,
        // No segment: nothing to check, and nothing to report here.
        Ok(None) => return,
        Err(e) => {
            session.report.notes.push(format!(
                "the metadata integrity hash could not be read: {e}"
            ));
            return;
        }
    };

    let metadata = match container.metadata_bytes() {
        Ok(bytes) => bytes,
        Err(e) => {
            session.report.notes.push(format!(
                "the metadata segment could not be re-read to check its integrity hash: {e}"
            ));
            return;
        }
    };

    let Ok(text) = std::str::from_utf8(&recorded) else {
        session
            .report
            .notes
            .push("the metadata integrity hash segment is not valid UTF-8".to_owned());
        return;
    };

    let locus = Locus::new(session.report.source_path.clone())
        .segment(crate::container::METADATA_HASH_SEGMENT);
    let graph = match Graph::parse(text.as_bytes(), &locus) {
        Ok(g) => g,
        Err(e) => {
            session.report.notes.push(format!(
                "the metadata integrity hash segment could not be parsed: {e}"
            ));
            return;
        }
    };

    let role = ObjectRole::Other(crate::container::METADATA_SEGMENT.to_owned());

    for subject in graph.subjects() {
        // A subject that is not a well-formed ARN is skipped rather than
        // guessed at; `conformance` is where a malformed one is reported.
        let Ok(arn) = Arn::parse(subject, &locus) else {
            continue;
        };
        for statement in graph.statements_for(subject) {
            let local = statement
                .predicate
                .rsplit_once(['#', '/'])
                .map_or(&*statement.predicate, |(_, name)| name);
            if local != "hash" {
                continue;
            }
            let crate::rdf::Value::Literal { lexical, datatype } = &statement.object else {
                continue;
            };
            let Some(datatype) = datatype else { continue };

            let stored = StoredHash {
                algorithm: HashAlgorithm::from_datatype(datatype),
                hex: lexical.clone(),
                predicate: "hash".to_owned(),
            };

            match digest_of(&stored.algorithm, &metadata) {
                Some(computed) => session.push(HashCheck::compared(
                    &arn,
                    role.clone(),
                    &stored,
                    Coverage::Segment,
                    &computed,
                )),
                None => session.push(HashCheck::declined(
                    &arn,
                    role.clone(),
                    &stored,
                    Coverage::Segment,
                    format!("{} is unavailable in this build", stored.algorithm.name()),
                )),
            }
        }
    }
}

/// Prepare a whole-image digest to ride the stream passes, if one can.
///
/// Returns the fused traversal for the single image whose plain digests it will
/// compute. Anything it refuses — a striped set, a map whose order does not
/// match part order, more than one image — simply gets no fused traversal, and
/// verification proceeds exactly as it did in Phase A.
///
/// Only a set is considered. A single-volume container already reads each
/// stored byte once per consumer with no cross-part coordination to gain, and
/// its images include AFF4-L logical forms whose bytes are a ZIP member rather
/// than a map.
fn prepare_fused_image(
    objects: &[crate::model::Aff4Object],
    container: &mut crate::container::Container,
    dialect: Dialect,
    locus: &Locus,
    striped: bool,
    session: &mut Session,
) -> Option<FusedImage> {
    if !striped {
        return None;
    }

    // Exactly one image, or the streams cannot be attributed to a single
    // traversal without deciding which image gets them.
    let mut images = objects.iter().filter(|o| o.role.is_image());
    let object = images.next()?;
    if images.next().is_some() {
        return None;
    }

    // Only digests computed over the image's bytes ride the traversal.
    // `blockMapHash` is built from the map's own segments and keeps its own
    // path, as does anything this build cannot compute.
    let hashes: Vec<&StoredHash> = object
        .hashes
        .iter()
        .filter(|h| !h.algorithm.is_block_map() && is_computable(&h.algorithm))
        .collect();
    if hashes.is_empty() {
        return None;
    }

    let image = Image::open_in_set(
        &object.arn,
        container.volumes_mut(),
        dialect.lexicon,
        dialect.mapping,
        locus,
    )
    .ok()?;
    let fused = FusedImage::prepare(object, &image, &hashes, locus)?;

    // The map's holes, which are legal but never silent: the filled bytes were
    // not recorded by the acquisition, so any digest over this image covers
    // content the spec supplied rather than content the imager measured. Said
    // here because the fused traversal replaces the call that would have said
    // it, and it costs nothing — it comes from the entries, not from reading.
    //
    // The read accounting is deliberately **not** stated here. `finish` pushes
    // the traversed figures when the pass covers the image, and the fallback
    // path states its own; emitting a third from here would list the same image
    // twice on a fallback, which is the duplicate an examiner cannot interpret.
    if let Some(deviation) = image.gap_deviation(locus, records_whole_image_digest(object)) {
        session.note(deviation.detail.clone());
    }

    Some(fused)
}

/// Verify one object, reading it from the volume that owns it.
///
/// Split out of the dispatch loop so each role's volume-selection reasoning
/// sits next to the call it governs.
#[allow(clippy::too_many_arguments)]
fn verify_object(
    object: &crate::model::Aff4Object,
    container: &mut crate::container::Container,
    graph: &Graph,
    dialect: Dialect,
    locus: &Locus,
    options: VerifyOptions,
    striped: bool,
    fused: Option<&mut FusedImage>,
    session: &mut Session,
) {
    let Dialect { mapping, .. } = dialect;
    match object.role {
        ObjectRole::ImageStream => {
            // Read this stream from whichever volume holds its bevies, and
            // read its *declaration* from the same volume. The primary's
            // graph holds only a stub for a sibling's stream, so passing
            // the primary's graph here would fail on the absent `size`.
            let held = container.volumes().holding(&object.arn, mapping).cloned();
            match &held {
                Some(volume_arn) => {
                    // Split the borrow: the graph and the volume come from
                    // the same set, so take them together.
                    if let Some((volume, stream_graph)) =
                        container.volumes_mut().volume_and_graph_mut(volume_arn)
                    {
                        verify_stream(
                            object,
                            volume,
                            stream_graph,
                            dialect,
                            locus,
                            options,
                            fused,
                            session,
                        );
                    }
                }
                None => verify_stream(
                    object,
                    container.volumes_mut().primary_mut(),
                    graph,
                    dialect,
                    locus,
                    options,
                    fused,
                    session,
                ),
            }
        }
        ObjectRole::Map => {
            // A map's segments live beside the volume that declares it.
            let owner = container
                .volumes()
                .declaring_volume(&object.arn, mapping)
                .cloned();
            let volume = match &owner {
                Some(arn) => container.volumes_mut().get_mut(arn),
                None => Some(container.volumes_mut().primary_mut()),
            };
            if let Some(volume) = volume {
                verify_map(object, volume, mapping, session);
            }
        }
        ObjectRole::BlockHashes => {
            // Every stripe stores every stream's block-hash segments, so
            // the primary usually has them — but a set whose primary does
            // not must still find them rather than declining.
            let owner = container
                .volumes()
                .holding_block_hashes(&object.arn, mapping)
                .cloned();
            let volume = match &owner {
                Some(arn) => container.volumes_mut().get_mut(arn),
                None => Some(container.volumes_mut().primary_mut()),
            };
            if let Some(volume) = volume {
                verify_block_hash_segment(object, volume, mapping, session);
            }
        }
        _ if object.role.is_image() => {
            if striped {
                verify_image_in_set(
                    object,
                    container.volumes_mut(),
                    dialect,
                    locus,
                    options,
                    session,
                );
            } else {
                verify_image(
                    object,
                    container.volumes_mut(),
                    graph,
                    dialect,
                    locus,
                    options,
                    session,
                );
            }
        }
        _ => {}
    }
}

/// Open a stream against the graph of the volume that declares it.
///
/// A sibling's stream is only a stub in the primary's graph — no `size` — so
/// opening it there fails, and a caller that treats failure as "nothing to
/// count" then drops it in silence. That is how eight parts of nine vanished
/// from the work estimate: the same assumption already corrected in
/// `verify_stream`.
fn open_declared_stream(
    object: &crate::model::Aff4Object,
    container: &mut crate::container::Container,
    holding: Option<&Arn>,
    graph: &Graph,
    lexicon: &Lexicon,
    locus: &Locus,
) -> Option<ImageStream> {
    match holding {
        Some(volume_arn) => container
            .volumes_mut()
            .volume_and_graph_mut(volume_arn)
            .and_then(|(_, stream_graph)| {
                ImageStream::open(&object.arn, stream_graph, lexicon, locus).ok()
            }),
        None => ImageStream::open(&object.arn, graph, lexicon, locus).ok(),
    }
}

/// Which per-chunk algorithms this stream has segments to compare against.
///
/// Without them block hashing adds neither work nor coverage, and saying so up
/// front is more useful than an unexplained absence in the report.
fn block_hash_algorithms(
    object: &crate::model::Aff4Object,
    volume: &dyn Volume,
    volume_arn: &Arn,
    mapping: NameMapping,
    options: VerifyOptions,
) -> Vec<HashAlgorithm> {
    let mut block = Vec::new();
    if options.block_hashes
        && let Some(base) = object.arn.member_name(volume_arn, mapping)
    {
        for (suffix, algorithm) in [("md5", HashAlgorithm::Md5), ("sha1", HashAlgorithm::Sha1)] {
            if !block_hash_segments(volume, &base, suffix).is_empty() {
                block.push(algorithm);
            }
        }
    }
    block
}

/// Estimate what verifying this container will require, without reading data.
///
/// Every figure comes from metadata already parsed, so this costs no I/O. Use
/// it to warn before a long run rather than leaving the user to guess.
///
/// # Errors
///
/// Propagates a failure to read or parse the container's metadata.
pub fn estimate_work(
    container: &mut crate::container::Container,
    options: VerifyOptions,
) -> Result<WorkEstimate> {
    let locus = Locus::new(container.volume().path());
    let graph = container.graph()?;
    let dialect = Dialect::of(container);
    let Dialect { lexicon, mapping } = dialect;

    // Every volume's streams, not just the primary's. A multi-part set's parts each
    // declare their own stream, so estimating from the primary alone described
    // one part of nine: the run then read 14.9 GiB against a 4.1 GiB total and
    // the meter reported 250%. `objects_across_volumes` short-circuits to the
    // summary for a single-volume container, so that case costs nothing new,
    // and the whole estimate remains metadata-only — no bevy is read here.
    let objects = container.objects_across_volumes()?;

    let mut estimate = WorkEstimate {
        block_hashes: options.block_hashes,
        ..WorkEstimate::default()
    };

    for object in &objects {
        let is_stream =
            matches!(object.role, ObjectRole::ImageStream) || declares_type(object, "ImageStream");
        if !is_stream {
            continue;
        }
        // A stream is read when it carries a digest OR when its block hashes
        // will be recomputed. A part of a multi-part set records no `aff4:hash` of
        // its own — one digest describes the whole image stream and lives in
        // part 001 — so testing for a digest alone estimated
        // zero bytes for an entire multi-part set, and the run then announced
        // nothing about what it was about to cost. Mirrors the same correction
        // made in `verify_stream`.
        let has_digest = object.hashes.iter().any(|h| h.predicate == "hash");
        if !has_digest && !options.block_hashes {
            continue;
        }
        let holding = container.volumes().holding(&object.arn, mapping).cloned();
        let Some(stream) =
            open_declared_stream(object, container, holding.as_ref(), &graph, lexicon, &locus)
        else {
            continue;
        };

        estimate.bytes_to_read = estimate.bytes_to_read.saturating_add(stream.size());
        estimate.bevies = estimate.bevies.saturating_add(stream.bevy_count());

        let codec = stream.codec().name().to_owned();
        if !estimate.codecs.contains(&codec) {
            estimate.codecs.push(codec);
        }

        // The volume that actually holds this stream's bevies, not the
        // primary. In a multi-part set part 002's segments are not members of part
        // 001, so asking the primary about them found nothing and reported zero
        // stored bytes for eight parts of nine.
        let volume_arn = holding
            .clone()
            .unwrap_or_else(|| container.volume().arn().clone());
        let volume = match &holding {
            Some(arn) => container.volumes_mut().get_mut(arn),
            None => None,
        };
        let volume: &dyn Volume = match volume {
            Some(volume) => volume,
            None => container.volume(),
        };

        // What the bevies occupy on disk, which is what the read will cost.
        let bevy_names: Vec<String> = (0..stream.bevy_count())
            .filter_map(|index| stream.bevy_name(&volume_arn, mapping, index))
            .collect();
        estimate.bytes_on_disk = estimate
            .bytes_on_disk
            .saturating_add(volume.stored_bytes(&bevy_names));

        let block = block_hash_algorithms(object, volume, &volume_arn, mapping, options);

        let mut linear = Vec::new();
        let mut not_recomputed = Vec::new();
        for hash in &object.hashes {
            if hash.predicate == "hash" {
                if is_computable(&hash.algorithm) {
                    linear.push(hash.algorithm.clone());
                } else {
                    not_recomputed.push((
                        hash.predicate.clone(),
                        format!("{} is not implemented in this build", hash.algorithm),
                    ));
                }
            }
        }

        estimate.streams.push(StreamPlan {
            arn: object.arn.clone(),
            size: stream.size(),
            codec: stream.codec().name().to_owned(),
            linear,
            not_recomputed,
            block_hashes: block,
        });
    }

    estimate_segment_stored(&objects, container, mapping, &mut estimate);

    estimate.bytes_to_read = estimate.bytes_to_read.saturating_add(estimate_volume_hash(
        &objects, container, &graph, dialect, &locus,
    ));

    // Streams are read one after another, so the run's peak cost is the widest
    // single stream rather than the sum. `MultiHasher` starts one thread per
    // algorithm once a stream records more than one, and those threads are
    // counted in this plan: a container recording five digests starts five.
    //
    // Both populations, not just streams. A traversal happens per stream AND
    // per image, and the image's digests come from its own object rather than
    // from any `StreamPlan` — sampling streams alone would report no digest
    // threads for a container whose image records several.
    let widest_stream = estimate.streams.iter().map(|s| s.linear.len()).max();
    let widest_image = objects
        .iter()
        .filter(|o| o.role.is_image() || matches!(o.role, ObjectRole::Volume))
        .map(|o| {
            o.hashes
                .iter()
                .filter(|h| !h.algorithm.is_block_map() && crate::hash::is_computable(&h.algorithm))
                .count()
        })
        .max();
    let widest = widest_stream
        .into_iter()
        .chain(widest_image)
        .max()
        .unwrap_or(0);
    estimate.threads = estimate.threads.with_digest_threads(widest);

    Ok(estimate)
}

/// The bytes a volume's `aff4:hash` adds to a run: one more pass over its
/// image, when [`verify_volume_hashes`] will check it.
fn estimate_volume_hash(
    objects: &[crate::model::Aff4Object],
    container: &mut crate::container::Container,
    graph: &Graph,
    dialect: Dialect,
    locus: &Locus,
) -> u64 {
    let Dialect { lexicon, mapping } = dialect;
    let volume_hashed = objects.iter().any(|o| {
        matches!(o.role, ObjectRole::Volume)
            && o.hashes
                .iter()
                .any(|h| h.predicate == "hash" && is_computable(&h.algorithm))
    });
    if volume_hashed
        && let Ok(image) = volume_hash_image(objects, container)
        && let Ok(image) = Image::open(
            &image.arn,
            container.volumes_mut().primary_mut(),
            graph,
            lexicon,
            mapping,
            locus,
        )
    {
        return image.size();
    }
    0
}

/// Add the data stored as plain ZIP members to a work estimate.
///
/// An AFF4-L container stores a small file as one ZIP segment rather than as an
/// image stream, and `verify_zip_segment_image` reads every byte of it. Counting
/// only streams therefore described a fraction of the run: on a 4.4 GiB logical
/// container the meter announced a 3.3 GiB total and then read past it, because
/// segment-stored files were work the estimate never admitted existed. The same
/// assumption the multi-part correction fixed for volumes, here for storage
/// form.
///
/// Metadata only, like the rest of the estimate: `uncompressed_bytes` reads the
/// central directory entry, never the member.
fn estimate_segment_stored(
    objects: &[crate::model::Aff4Object],
    container: &crate::container::Container,
    mapping: NameMapping,
    estimate: &mut WorkEstimate,
) {
    let volume_arn = container.volume().arn().clone();
    let volume = container.volume();

    for object in objects {
        if !object.role.is_image() || !is_zip_segment(object) {
            continue;
        }
        let Some(member) = object.arn.member_name(&volume_arn, mapping) else {
            continue;
        };
        // Both spellings, for the same reason `verify_zip_segment_image` tries
        // both: pyaff4 writes legal characters unescaped. Only under the
        // escaped mapping, though — see `verify_zip_segment_image` for why an
        // unescaping fallback is wrong when nothing was escaped.
        let found = if volume.uncompressed_bytes(&member).is_some() {
            Some(member)
        } else if mapping == NameMapping::Escaped {
            let unescaped = crate::arn::unescape(&member);
            volume.uncompressed_bytes(&unescaped).map(|_| unescaped)
        } else {
            None
        };
        let Some(name) = found else { continue };
        let Some(size) = volume.uncompressed_bytes(&name) else {
            continue;
        };
        estimate.bytes_to_read = estimate.bytes_to_read.saturating_add(size);
        estimate.bytes_on_disk = estimate
            .bytes_on_disk
            .saturating_add(volume.stored_bytes(std::slice::from_ref(&name)));
    }
}

/// A hasher whose threads are inside the run's reported budget.
///
/// `MultiHasher` starts one thread per algorithm once there is more than one.
/// They are counted in `ThreadPlan`: a container recording five digests starts
/// five, and a total that omitted them would call itself a capped run while
/// exceeding the cap. Algorithms beyond the cap are
/// hashed on the calling thread rather than skipped: staying within a budget
/// must never cost a comparison.
fn budgeted_hasher(algorithms: &[HashAlgorithm]) -> (MultiHasher, crate::parallel::ThreadPlan) {
    let plan = crate::parallel::ThreadPlan::for_host().with_digest_threads(algorithms.len());
    let hasher = MultiHasher::with_thread_cap(algorithms, plan.digesters);
    (hasher, plan)
}

/// The whole-image digest, computed from the stream passes instead of its own.
///
/// Traversing a multi-part set twice over — once per part to check that part's
/// stored bytes, then once more through the map to compute the image's digest
/// — reads the same bytes for both. The bytes are identical — only the consumer differs — so a nine-part
/// set would decompress 14.9 GiB twice to learn two things about the same data.
///
/// This rides the stream passes instead. Each part's traversal feeds its
/// decompressed chunks here as well as to that part's own consumers, and the
/// described runs between them are reconstructed from the map at the boundaries
/// where they belong.
///
/// Only eligible when image order and part order coincide — see
/// [`FusedImage::prepare`], which refuses rather than guesses.
struct FusedImage {
    /// The image being computed.
    arn: Arn,
    /// Its role, for the checks this produces.
    role: ObjectRole,
    /// The recorded digests this traversal will satisfy.
    hashes: Vec<StoredHash>,
    /// The hasher, fed in image address order.
    hasher: MultiHasher,
    /// Every run in image order, walked as the streams arrive.
    runs: Vec<crate::map::ImageRun>,
    /// The map, for reconstructing described runs.
    map: crate::map::Map,
    /// How far through `runs` the traversal has advanced.
    position: usize,
    /// What has been delivered, stored against described.
    accounting: ReadAccounting,
    /// The image's declared size, for the closing check.
    size: u64,
    /// Set when a described run could not be reconstructed; reported at finish.
    failure: Option<String>,
}

/// What a stream pass must do for the fused image, decided before it starts.
enum FusedRole {
    /// This stream contributes no bytes to the fused traversal.
    None,
    /// Feed every chunk to the image hasher as well.
    Feeding,
}

impl FusedImage {
    /// Prepare a fused traversal, or refuse if the ordering cannot be trusted.
    ///
    /// Returns `None` whenever the fused path would have to guess. Every
    /// refusal leaves the caller on the Phase A behavior — a separate image
    /// traversal — which is slower and always correct. A wrong digest is far
    /// worse than a slow one.
    fn prepare(
        object: &crate::model::Aff4Object,
        image: &Image,
        hashes: &[&StoredHash],
        locus: &Locus,
    ) -> Option<Self> {
        // Feeding bytes as the parts arrive is only sound when part order is
        // image order; otherwise the digest would be confidently wrong.
        if !image.is_sequential() {
            return None;
        }
        let runs = image.map().runs(locus).ok()?;

        let algorithms: Vec<HashAlgorithm> = hashes.iter().map(|h| h.algorithm.clone()).collect();
        let (image_hasher, _) = budgeted_hasher(&algorithms);

        Some(Self {
            arn: object.arn.clone(),
            role: object.role.clone(),
            hashes: hashes.iter().map(|h| (*h).clone()).collect(),
            hasher: image_hasher,
            runs,
            map: image.map().clone(),
            position: 0,
            accounting: ReadAccounting {
                gap_fill: image.map().gaps().fill.clone(),
                ..ReadAccounting::default()
            },
            size: image.size(),
            failure: None,
        })
    }

    /// What the stream about to be read owes this traversal.
    ///
    /// Reconstructs every described run standing between the last stored run
    /// and this stream's first, so the hasher receives the image in address
    /// order rather than stored-bytes-only order.
    fn before_stream(&mut self, stream: &Arn, locus: &Locus) -> FusedRole {
        if self.failure.is_some() {
            return FusedRole::None;
        }
        // Nothing may be skipped: if the next stored run is not this stream's,
        // the parts are arriving out of image order and this traversal cannot
        // be trusted. Emit the described runs up to the next stored run, then
        // check whose it is.
        self.emit_described_until_stored(locus);
        match self.runs.get(self.position) {
            Some(crate::map::ImageRun::Stored { stream: next, .. })
                if next.as_str() == stream.as_str() =>
            {
                FusedRole::Feeding
            }
            _ => FusedRole::None,
        }
    }

    /// Reconstruct described runs until the next stored run, or the end.
    fn emit_described_until_stored(&mut self, locus: &Locus) {
        while let Some(run) = self.runs.get(self.position) {
            let crate::map::ImageRun::Described { position } = run else {
                return;
            };
            let position = *position;
            // Split the borrow: `emit_described` reads the map while the sink
            // writes the hasher, and both are fields of `self`.
            let Self { map, hasher, .. } = self;
            let emitted = map.emit_described(
                position,
                &mut |bytes| {
                    hasher.update(bytes);
                    Ok(())
                },
                locus,
            );
            match emitted {
                Ok(accounting) => {
                    self.accounting.described = self
                        .accounting
                        .described
                        .saturating_add(accounting.described);
                    self.accounting.gap_filled = self
                        .accounting
                        .gap_filled
                        .saturating_add(accounting.gap_filled);
                    self.accounting.unknown_placeholder = self
                        .accounting
                        .unknown_placeholder
                        .saturating_add(accounting.unknown_placeholder);
                }
                Err(error) => {
                    self.failure =
                        Some(format!("a described region could not be produced: {error}"));
                    return;
                }
            }
            self.position += 1;
        }
    }

    /// Take this stream's decompressed bytes.
    fn feed(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.accounting.stored = self.accounting.stored.saturating_add(bytes.len() as u64);
    }

    /// Close out the stored run a finished stream pass covered.
    fn after_stream(&mut self) {
        if let Some(crate::map::ImageRun::Stored { .. }) = self.runs.get(self.position) {
            self.position += 1;
        }
    }

    /// Mark the traversal unusable, so no digest is reported from partial data.
    fn abandon(&mut self, reason: String) {
        if self.failure.is_none() {
            self.failure = Some(reason);
        }
    }

    /// Whether every run was delivered and the totals agree.
    ///
    /// A short traversal must never produce a digest: it would be a digest over
    /// less than the image and would look authoritative.
    fn finish(mut self, locus: &Locus, session: &mut Session) -> bool {
        self.emit_described_until_stored(locus);

        if let Some(reason) = self.failure {
            session.note(format!(
                "image {} was not verified in one pass: {reason}",
                self.arn
            ));
            return false;
        }
        if self.position != self.runs.len() {
            session.note(format!(
                "image {} was not verified in one pass: {} of {} runs were delivered",
                self.arn,
                self.position,
                self.runs.len()
            ));
            return false;
        }
        if self.accounting.total() != self.size {
            session.note(format!(
                "image {} was not verified in one pass: {} bytes were delivered but it declares {}",
                self.arn,
                self.accounting.total(),
                self.size
            ));
            return false;
        }

        session
            .report
            .read_accounting
            .retain(|e| e.image.as_str() != self.arn.as_str());
        session.report.read_accounting.push(ImageAccounting {
            image: self.arn.clone(),
            accounting: self.accounting,
            traversed: true,
        });

        // Matched by algorithm, never by position: `finish` may reorder or omit
        // one this build cannot compute.
        let digests = self.hasher.finish();
        for hash in &self.hashes {
            match digests.iter().find(|d| d.algorithm() == &hash.algorithm) {
                Some(computed) => session.push(HashCheck::compared(
                    &self.arn,
                    self.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    computed,
                )),
                None => session.push(HashCheck::declined(
                    &self.arn,
                    self.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    format!("this build cannot compute {}", hash.algorithm),
                )),
            }
        }
        true
    }
}

/// Verify an `ImageStream`'s linear bitstream hashes.
#[allow(clippy::too_many_arguments)]
fn verify_stream(
    object: &crate::model::Aff4Object,
    volume: &mut crate::zip::ZipVolume,
    graph: &Graph,
    dialect: Dialect,
    locus: &Locus,
    options: VerifyOptions,
    fused: Option<&mut FusedImage>,
    session: &mut Session,
) {
    // Only `aff4:hash` is the linear bitstream digest over the stream's data.
    let recorded: Vec<&StoredHash> = object
        .hashes
        .iter()
        .filter(|h| h.predicate == "hash")
        .collect();

    let stream = match ImageStream::open(&object.arn, graph, dialect.lexicon, locus) {
        Ok(stream) => stream,
        Err(error) => {
            // The fused image traversal was counting on this stream's bytes.
            // Without them its digest would cover less than the image, so it is
            // abandoned rather than finished short.
            if let Some(fused) = fused {
                fused.abandon(format!(
                    "stream {} could not be opened: {error}",
                    object.arn
                ));
            }
            for hash in &object.hashes {
                session.push(HashCheck::from_read_error(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::StoredStream,
                    format!("the stream could not be opened: {error}"),
                    &error,
                ));
            }
            return;
        }
    };

    verify_stream_index_hashes(object, &stream, volume, graph, dialect, session);

    let mut blocks = wanted_block_digests(object, volume, dialect.mapping, options);

    // A stream's own digest and its per-chunk block hashes are separate claims:
    // the first attests the stored bytes as a whole, the second attests each
    // chunk. Only when there is neither is there nothing to do.
    //
    // This decision sits below the `blocks` binding for a reason. A part of a
    // multi-part set records no `aff4:hash` of its own — one digest describes the
    // whole image stream and lives in part 001 — so
    // returning on `recorded.is_empty()` alone skipped every leaf in the set,
    // while the identical evidence in one file was checked in full.
    //
    // A fused image traversal is a third claim on these bytes: a part carrying
    // neither its own digest nor block-hash segments still owes the image its
    // stored run, so the pass runs when one is waiting on this stream.
    let mut fused = fused;
    let feeding = match fused.as_deref_mut() {
        Some(fused) => matches!(fused.before_stream(&object.arn, locus), FusedRole::Feeding),
        None => false,
    };
    if recorded.is_empty() && blocks.is_none() && !feeding {
        return;
    }

    let algorithms: Vec<HashAlgorithm> = recorded.iter().map(|h| h.algorithm.clone()).collect();
    // ONE plan governs the whole object: the digest threads are taken out of the
    // worker share, and the reader pipeline is then built from what remains.
    // Deriving a second plan here would hand the pipeline its full worker count
    // while the digest threads were already running, so the process would hold
    // far more threads than the run reported.
    let (mut hasher, plan) = budgeted_hasher(&algorithms);
    let chunk_size = stream.chunk_size();
    let mut carry: Vec<u8> = Vec::new();

    // This is where a large container spends its minutes: 256 GiB of LZ4 to
    // decompress and hash. Emitting per chunk keeps a caller's display honest
    // without the library deciding how often to repaint.
    let progress = std::cell::RefCell::new(&mut *session.progress);
    let arn = object.arn.clone();
    let total = Some(stream.size());
    let bevy_total = stream.bevy_count();
    let mut done: u64 = 0;

    // One read, many consumers: this stream's own digest, its
    // per-chunk block hashes, and — when the parts arrive in image order — the
    // whole-image digest, all from the same decompressed chunk.
    let mut image = if feeding { fused.as_deref_mut() } else { None };
    let mut sink = |bytes: &[u8]| {
        hasher.update(bytes);
        if let Some(blocks) = blocks.as_mut() {
            blocks.feed(bytes, chunk_size, &mut carry);
        }
        if let Some(image) = image.as_deref_mut() {
            image.feed(bytes);
        }
        done += bytes.len() as u64;
        progress.borrow_mut().on(Progress::Bytes {
            arn: &arn,
            done,
            total,
        });
        Ok(())
    };
    let mut on_bevy = |bevies_done: u64| {
        progress.borrow_mut().on(Progress::BevyCompleted {
            arn: &arn,
            done: bevies_done,
            total: bevy_total,
        });
    };

    let read = crate::parallel::read_stream(
        &stream,
        volume,
        dialect.mapping,
        plan,
        &mut sink,
        &mut on_bevy,
        locus,
    );
    // `sink` held a reborrow of `fused`; ending it here frees `fused` for the
    // completion paths below.
    let _ = image;

    if let Err(error) = &read {
        report_stream_read_failure(object, &recorded, fused.as_deref_mut(), error, session);
        return;
    }
    note_past_end(object, &stream, &read, session);

    if feeding && let Some(fused) = fused {
        fused.after_stream();
    }

    compare_stream_digests(object, &recorded, &hasher.finish(), session);

    if let Some(mut blocks) = blocks {
        blocks.finish(&mut carry);
        verify_block_hashes(
            &object.arn,
            &stream,
            &blocks,
            volume,
            dialect.mapping,
            session,
        );
    }
}

/// How many entries past a stream's end a note lists before summarizing.
const PAST_END_LISTED: usize = 8;

/// Describe the bevy-index entries a stream lists past its declared end.
///
/// Not a deviation and not a failure: these entries add no byte to the
/// stream, so no digest covers them and none was affected by them. But stored
/// data sits there, and a report that passed over it in silence would leave
/// the examiner unaware it exists. A failed read notes nothing here: it is
/// reported against the digests the stream claimed.
fn note_past_end(
    object: &crate::model::Aff4Object,
    stream: &ImageStream,
    read: &Result<Vec<crate::stream::EntryPastEnd>>,
    session: &mut Session,
) {
    use crate::stream::PastEndContent;
    use std::fmt::Write as _;

    let Ok(past_end) = read else { return };
    if past_end.is_empty() {
        return;
    }
    let arn = &object.arn;
    let mut note = format!(
        "Stream {arn} declares aff4:size {} ({} chunk(s) of {} bytes), but its bevy \
         index lists {} entry(ies) past that end. They add no byte to the stream \
         and no recorded digest covers them; they were described, not decoded as \
         evidence:",
        stream.size(),
        stream.size().div_ceil(stream.chunk_size() as u64),
        stream.chunk_size(),
        past_end.len(),
    );
    for entry in past_end.iter().take(PAST_END_LISTED) {
        let _ = write!(note, "\n    {entry}");
    }
    if past_end.len() > PAST_END_LISTED {
        let _ = write!(
            note,
            "\n    ...and {} more",
            past_end.len() - PAST_END_LISTED
        );
    }
    let all_empty = past_end
        .iter()
        .all(|e| matches!(e.content, PastEndContent::Decoded { length: 0, .. }));
    if all_empty && stream.size().is_multiple_of(stream.chunk_size() as u64) {
        note.push_str(
            "\n  The stream ends exactly on a chunk boundary, and an empty block \
             after it is consistent with a writer that flushed its chunk buffer \
             unconditionally at close.",
        );
    }
    session.note(note);
}

/// Record that a stream could not be read, against every digest it claimed.
///
/// A fused image traversal counting on these bytes is abandoned rather than
/// finished short: its digest would otherwise cover less than the image while
/// still being reported as the image's.
fn report_stream_read_failure(
    object: &crate::model::Aff4Object,
    recorded: &[&StoredHash],
    fused: Option<&mut FusedImage>,
    error: &crate::error::Error,
    session: &mut Session,
) {
    if let Some(fused) = fused {
        fused.abandon(format!("stream {} could not be read: {error}", object.arn));
    }
    for hash in recorded {
        session.push(HashCheck::from_read_error(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::StoredStream,
            format!("the stream could not be read: {error}"),
            error,
        ));
    }
}

/// The per-chunk digests this stream's pass should gather, if any.
///
/// Decided before the read: a stream that records no block-hash segments gets
/// no per-chunk hashing at all, rather than computing digests that
/// `verify_block_hashes` would find nothing to compare against. Gathering them
/// in the same pass is what keeps a terabyte container from being read twice.
fn wanted_block_digests(
    object: &crate::model::Aff4Object,
    volume: &mut crate::zip::ZipVolume,
    mapping: NameMapping,
    options: VerifyOptions,
) -> Option<BlockDigests> {
    options.block_hashes.then(|| {
        object
            .arn
            .member_name(&volume.arn().clone(), mapping)
            .and_then(|base| BlockDigests::wanted(volume, &base))
    })?
}

/// Compare a stream's recorded digests against what the pass computed.
///
/// Matched by algorithm, never by position: `finish` may reorder its results or
/// omit one this build cannot compute, and a digest compared against the wrong
/// algorithm's value would report a mismatch on intact evidence.
fn compare_stream_digests(
    object: &crate::model::Aff4Object,
    recorded: &[&StoredHash],
    digests: &[Digest],
    session: &mut Session,
) {
    for hash in recorded {
        match digests.iter().find(|d| d.algorithm() == &hash.algorithm) {
            Some(computed) => session.push(HashCheck::compared(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::StoredStream,
                computed,
            )),
            None => session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::StoredStream,
                format!("this build cannot compute {}", hash.algorithm),
            )),
        }
    }
}

/// Verify the two digests a stream records besides its `aff4:hash`.
///
/// `imageStreamIndexHash` **is** SHA-512 over the bevy index segment's bytes —
/// measured against `Base-Linear.aff4`, where the recorded value reproduces
/// exactly.
///
/// `imageStreamHash` is a digest over other digests, constructed as
/// [`image_stream_hash_input`] describes. No specification defines either
/// term; both constructions are the writers' own, reproduced on every corpus
/// container that records them.
fn verify_stream_index_hashes(
    object: &crate::model::Aff4Object,
    stream: &ImageStream,
    volume: &mut dyn Volume,
    graph: &Graph,
    dialect: Dialect,
    session: &mut Session,
) {
    let wants_index = object.hashes.iter().any(|h| {
        matches!(
            h.predicate.as_str(),
            "imageStreamIndexHash" | "imageStreamHash"
        )
    });
    // Read once: both digests take the same concatenated index segments.
    let index = if wants_index {
        read_index_segments(stream, volume, dialect.mapping)
    } else {
        Ok(Vec::new())
    };

    for hash in &object.hashes {
        match hash.predicate.as_str() {
            "hash" => {}
            "imageStreamIndexHash" => match &index {
                Ok(bytes) => push_digest_check(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::Segment,
                    bytes,
                    session,
                ),
                Err(reason) => session.push(HashCheck::declined(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::Segment,
                    reason.clone(),
                )),
            },
            "imageStreamHash" => {
                let input = index.clone().and_then(|index| {
                    let block_hashes = block_hashes_hashes(object, volume, graph, dialect)?;
                    let index_types: Vec<&HashAlgorithm> = object
                        .hashes
                        .iter()
                        .filter(|h| {
                            matches!(
                                h.predicate.as_str(),
                                "imageStreamIndexHash" | "imageStreamHash"
                            )
                        })
                        .map(|h| &h.algorithm)
                        .collect();
                    let index_digests = index_digests(&index, &index_types)?;
                    let recorded: Vec<&StoredHash> = object
                        .hashes
                        .iter()
                        .filter(|h| h.predicate == "hash")
                        .collect();
                    image_stream_hash_input(&recorded, &block_hashes, &index_digests)
                });
                match input {
                    Ok(bytes) if construction_rank(&hash.algorithm).is_some() => {
                        push_digest_check(
                            &object.arn,
                            object.role.clone(),
                            hash,
                            Coverage::Composite,
                            &bytes,
                            session,
                        );
                    }
                    Ok(_) => session.push(HashCheck::declined(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        Coverage::Composite,
                        format!(
                            "the construction is known only for MD5, SHA-1, SHA-256, \
                             SHA-512, and BLAKE2b, not {}",
                            hash.algorithm
                        ),
                    )),
                    Err(reason) => session.push(HashCheck::declined(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        Coverage::Composite,
                        reason,
                    )),
                }
            }
            other => session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Unidentified,
                format!("unknown digest {other}; not found in reference implementation"),
            )),
        }
    }
}

/// A stream's bevy index segments, concatenated in bevy order.
///
/// A bevy with no index segment contributes nothing; the digest over the
/// remainder then fails to match, which is the finding.
fn read_index_segments(
    stream: &ImageStream,
    volume: &mut dyn Volume,
    mapping: NameMapping,
) -> std::result::Result<Vec<u8>, String> {
    let volume_arn = volume.arn().clone();
    let Some(base) = stream.arn().member_name(&volume_arn, mapping) else {
        return Err(format!(
            "{} cannot be named as a member of {volume_arn}",
            stream.arn()
        ));
    };

    let mut bytes = Vec::new();
    for bevy in 0..stream.bevy_count() {
        let name = format!("{base}/{bevy:08}{}", crate::stream::INDEX_SUFFIX);
        if !volume.has_segment(&name) {
            continue;
        }
        let segment = volume
            .read_segment(&name)
            .map_err(|error| format!("{name} could not be read: {error}"))?;
        bytes.extend_from_slice(&segment);
    }
    Ok(bytes)
}

/// Where an algorithm falls in the order `imageStreamHash` concatenates its
/// inputs, or [`None`] for one the construction does not admit.
///
/// The order is `Md5`, `Sha1`, `Sha256`, `Sha512`, `Blake2b` — the five algorithms of
/// v1.0a §6.2's table, in that table's order.
fn construction_rank(algorithm: &HashAlgorithm) -> Option<u8> {
    match algorithm {
        HashAlgorithm::Md5 => Some(1),
        HashAlgorithm::Sha1 => Some(2),
        HashAlgorithm::Sha256 => Some(3),
        HashAlgorithm::Sha512 => Some(4),
        HashAlgorithm::Blake2b => Some(5),
        _ => None,
    }
}

/// One block-hash digest feeding `imageStreamHash`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockHashesHash {
    /// The per-chunk algorithm, named by the segment suffix.
    per_chunk: HashAlgorithm,
    /// The algorithm the stream's `<stream>/blockhash.<suffix>` subject
    /// records its `aff4:hash` under.
    digest: HashAlgorithm,
    /// That digest, recomputed over the concatenated block-hash segments.
    bytes: Vec<u8>,
}

/// Recompute the digest of every block-hash segment set the stream records.
///
/// Which sets count is decided by the metadata: one for each `aff4:hash` on a
/// `<stream>/blockhash.<suffix>` subject. The value used is recomputed from
/// the stored segments, never copied from that recorded `aff4:hash`, so a
/// damaged block-hash segment fails `imageStreamHash` as well as its own
/// check. Whether the segments agree with the stream's chunks is the separate
/// block-hash check.
fn block_hashes_hashes(
    object: &crate::model::Aff4Object,
    volume: &mut dyn Volume,
    graph: &Graph,
    dialect: Dialect,
) -> std::result::Result<Vec<BlockHashesHash>, String> {
    let volume_arn = volume.arn().clone();
    let hash_iri = dialect.lexicon.iri(dialect.lexicon.hash);
    let mut found = Vec::new();

    for (per_chunk, suffix) in BLOCK_HASH_ALGORITHMS {
        let subject = format!("{}/blockhash.{suffix}", object.arn.as_str());
        for value in graph.objects(&subject, &hash_iri) {
            let crate::rdf::Value::Literal {
                datatype: Some(datatype),
                ..
            } = value
            else {
                return Err(format!("{subject} records an aff4:hash with no datatype"));
            };
            let digest = HashAlgorithm::from_datatype(datatype);
            if construction_rank(&digest).is_none() {
                return Err(format!(
                    "{subject} records its digest as {digest}, which the \
                     construction does not admit"
                ));
            }

            let Some(base) = object.arn.member_name(&volume_arn, dialect.mapping) else {
                return Err(format!(
                    "{} cannot be named as a member of {volume_arn}",
                    object.arn
                ));
            };
            let segments = block_hash_segments(volume, &base, suffix);
            if segments.is_empty() {
                return Err(format!(
                    "no {suffix} block-hash segments are stored under {base}"
                ));
            }
            let mut bytes = Vec::new();
            for name in &segments {
                let segment = volume.read_segment(name).map_err(|error| {
                    format!("block-hash segment {name} could not be read: {error}")
                })?;
                bytes.extend_from_slice(&segment);
            }
            let bytes = raw_digest(&digest, &bytes)
                .ok_or_else(|| format!("this build cannot compute {digest}"))?;
            found.push(BlockHashesHash {
                per_chunk: per_chunk.clone(),
                digest,
                bytes,
            });
        }
    }
    Ok(found)
}

/// The index segments' digest under each distinct algorithm in `types`.
fn index_digests(
    index: &[u8],
    types: &[&HashAlgorithm],
) -> std::result::Result<Vec<(HashAlgorithm, Vec<u8>)>, String> {
    let mut digests: Vec<(HashAlgorithm, Vec<u8>)> = Vec::new();
    for algorithm in types {
        if digests.iter().any(|(seen, _)| seen == *algorithm) {
            continue;
        }
        if construction_rank(algorithm).is_none() {
            return Err(format!(
                "the stream records an index digest as {algorithm}, which the \
                 construction does not admit"
            ));
        }
        let bytes = raw_digest(algorithm, index)
            .ok_or_else(|| format!("this build cannot compute {algorithm}"))?;
        digests.push(((*algorithm).clone(), bytes));
    }
    Ok(digests)
}

/// The bytes `imageStreamHash` is a digest of.
///
/// No AFF4 document defines `imageStreamHash`. This construction is the one
/// pyaff4 2.0 implements, and it reproduces the value Evimetry recorded on
/// every corpus container that carries one. Three groups of raw digests,
/// concatenated in order, each ordered by [`construction_rank`]:
///
/// 1. the stream's **recorded** `aff4:hash` values. Recorded, not recomputed:
///    this is why `Base-Linear.aff4` and `Base-Linear-AllHashes.aff4`, whose
///    stored segments are byte-identical, record different values. An
///    algorithm outside the five is left out, as the writer leaves it out;
/// 2. each [`BlockHashesHash`], ordered by per-chunk algorithm and then by
///    digest algorithm;
/// 3. the digest of the concatenated index segments under each algorithm that
///    either `imageStreamIndexHash` or `imageStreamHash` is recorded under.
///
/// A match therefore shows that the record is consistent with the stored
/// index and block-hash segments. It does not show that the stream's bytes
/// are intact; the stream's own `aff4:hash` check does that.
///
/// # Errors
///
/// Returns the reason when the input cannot be formed without a guess: a
/// recorded digest that is not hex, or two different recorded values under
/// one algorithm.
fn image_stream_hash_input(
    recorded: &[&StoredHash],
    block_hashes: &[BlockHashesHash],
    index_digests: &[(HashAlgorithm, Vec<u8>)],
) -> std::result::Result<Vec<u8>, String> {
    let mut stream_hashes: Vec<(u8, Vec<u8>)> = Vec::new();
    for hash in recorded {
        let Some(rank) = construction_rank(&hash.algorithm) else {
            continue;
        };
        let bytes = decode_hex(&hash.hex).ok_or_else(|| {
            format!(
                "the recorded {} aff4:hash {} is not a hex digest",
                hash.algorithm, hash.hex
            )
        })?;
        match stream_hashes.iter().find(|(seen, _)| *seen == rank) {
            Some((_, earlier)) if *earlier == bytes => {}
            Some(_) => {
                return Err(format!(
                    "the stream records two different {} aff4:hash values, so \
                     the input is ambiguous",
                    hash.algorithm
                ));
            }
            None => stream_hashes.push((rank, bytes)),
        }
    }
    stream_hashes.sort_by_key(|(rank, _)| *rank);

    let mut block_hashes: Vec<&BlockHashesHash> = block_hashes.iter().collect();
    block_hashes.sort_by_key(|h| {
        (
            construction_rank(&h.per_chunk),
            construction_rank(&h.digest),
        )
    });

    let mut index: Vec<&(HashAlgorithm, Vec<u8>)> = index_digests.iter().collect();
    index.sort_by_key(|(algorithm, _)| construction_rank(algorithm));

    let mut input = Vec::new();
    for (_, bytes) in &stream_hashes {
        input.extend_from_slice(bytes);
    }
    for hash in block_hashes {
        input.extend_from_slice(&hash.bytes);
    }
    for (_, bytes) in index {
        input.extend_from_slice(bytes);
    }
    Ok(input)
}

/// Decode a hex digest, in either case, or [`None`] if it is not hex.
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    // Checked first because `from_str_radix` accepts a leading `+`.
    if bytes.is_empty()
        || !bytes.len().is_multiple_of(2)
        || !bytes.iter().all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// The block-hash segments a stream actually has, for one algorithm suffix.
///
/// Resolved by asking which names exist under the stream's prefix, rather than
/// generating a candidate name per bevy and probing for each. On a container
/// with 8215 bevies the probing form cost tens of thousands of lookups per
/// algorithm — and on a container with no block hashes at all, every one of
/// them was a miss.
///
/// Returned in bevy order, which is name order: bevy numbers are zero-padded
/// to eight digits precisely so they sort correctly.
/// Whether this volume holds the stream's **bevy data**, not merely metadata
/// or block-hash segments about it.
///
/// This is the discriminator for which streams contribute to a map's
/// `blockMapHash`, and it is deliberately *not* "can the stream's segments be
/// named in this volume".
///
/// In the striped corpus fixture each volume stores **both** streams'
/// block-hash segments while holding only **one** stream's bevies, and each
/// stripe's recorded `blockMapHash` covers only the stream whose bevies are
/// local. Verified by recomputation against
/// `AFF4Std/Striped/Base-Linear_{1,2}.aff4`:
///
/// | inputs | stripe 1 | stripe 2 |
/// |---|---|---|
/// | local stream only | matches `904c68e4…` | matches `1a9618d0…` |
/// | local + foreign | no match | no match |
/// | foreign + local | no match | no match |
///
/// So presence of a `.blockHash.*` segment does **not** mean the stream counts,
/// and a resolver that later makes foreign segments readable must not start
/// including them. Bevy presence is the test that survives that change.
fn volume_holds_stream_data(volume: &dyn Volume, stream: &Arn, mapping: NameMapping) -> bool {
    let Some(base) = stream.member_name(volume.arn(), mapping) else {
        return false;
    };
    // A bevy is a plain zero-padded number with no extension; `.index` and
    // `.blockHash.*` siblings share the prefix and must not count.
    volume
        .segments_with_prefix(&format!("{base}/"))
        .into_iter()
        .any(|name| {
            name.rsplit_once('/')
                .is_some_and(|(_, leaf)| crate::zip::is_bevy_number(leaf))
        })
}

fn block_hash_segments(volume: &dyn Volume, base: &str, suffix: &str) -> Vec<String> {
    let tail = format!("{BLOCK_HASH_SUFFIX}{suffix}");
    let mut found: Vec<String> = volume
        .segments_with_prefix(&format!("{base}/"))
        .into_iter()
        .filter(|name| name.ends_with(&tail))
        .collect();
    found.sort();
    found
}

/// Per-chunk digests, accumulated while a stream is read.
///
/// Only the algorithms whose block-hash segments are actually present are
/// computed. A digest with nothing to compare against is pure cost: on a
/// 256 GiB container with no block-hash segments at all, hashing every chunk
/// with MD5 and SHA-1 and then discarding both accounted for the majority of
/// `verify`'s runtime. `wanted` is decided once, before the read begins.
#[derive(Default)]
struct BlockDigests {
    /// One accumulator per algorithm the stream actually records, paired with
    /// the segment suffix it was found under.
    ///
    /// A list rather than a field per algorithm: AFF4 Standard v1.0a §6.2 names
    /// five and says implementations "MAY generate Block Hashes using multiple
    /// algorithms", so which are present is a property of the container being
    /// read, not something a reader can enumerate in advance. It was two fields
    /// until Phase 10, which silently ignored a container recording SHA-256.
    accumulators: Vec<(HashAlgorithm, &'static str, Vec<u8>)>,
}

/// Every algorithm AFF4 Standard v1.0a §6.2's table names, with its suffix.
const BLOCK_HASH_ALGORITHMS: &[(HashAlgorithm, &str)] = &[
    (HashAlgorithm::Md5, "md5"),
    (HashAlgorithm::Sha1, "sha1"),
    (HashAlgorithm::Sha256, "sha256"),
    (HashAlgorithm::Sha512, "sha512"),
    (HashAlgorithm::Blake2b, "blake2b"),
];

impl BlockDigests {
    /// Every algorithm enabled, for tests that exercise chunking itself.
    #[cfg(test)]
    fn all() -> Self {
        Self {
            accumulators: BLOCK_HASH_ALGORITHMS
                .iter()
                .map(|(a, s)| (a.clone(), *s, Vec::new()))
                .collect(),
        }
    }

    /// Enable only the algorithms this stream records block hashes for.
    ///
    /// Returns [`None`] when the stream records none, so the caller can skip
    /// per-chunk hashing entirely rather than run it into a void.
    fn wanted(volume: &dyn Volume, base: &str) -> Option<Self> {
        let accumulators: Vec<_> = BLOCK_HASH_ALGORITHMS
            .iter()
            .filter(|(_, suffix)| !block_hash_segments(volume, base, suffix).is_empty())
            .map(|(algorithm, suffix)| (algorithm.clone(), *suffix, Vec::new()))
            .collect();
        if accumulators.is_empty() {
            return None;
        }
        Some(Self { accumulators })
    }
}

impl BlockDigests {
    /// Absorb the next slice, emitting a digest per completed chunk.
    ///
    /// `read_all` delivers chunk-sized slices today, but nothing in its
    /// contract promises that, so slices are re-cut to chunk boundaries here.
    /// A block hasher that assumed one slice per chunk would silently compute
    /// the wrong digests if that ever changed.
    fn feed(&mut self, bytes: &[u8], chunk_size: usize, carry: &mut Vec<u8>) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let want = chunk_size.saturating_sub(carry.len());
            let take = want.min(rest.len());
            carry.extend_from_slice(&rest[..take]);
            rest = &rest[take..];

            if carry.len() == chunk_size {
                self.emit(carry);
                carry.clear();
            }
        }
    }

    /// Emit the final, short chunk if there is one.
    fn finish(&mut self, carry: &mut Vec<u8>) {
        if !carry.is_empty() {
            self.emit(carry);
            carry.clear();
        }
    }

    fn emit(&mut self, chunk: &[u8]) {
        for (algorithm, _, acc) in &mut self.accumulators {
            if let Some(digest) = digest_of(algorithm, chunk) {
                acc.extend_from_slice(&hex_to_bytes(digest.hex()));
            }
        }
    }
}

/// Compare recomputed per-chunk digests against the stream's block-hash
/// segments.
///
/// This is the leaf level of the tree. The composite digests establish that a
/// block-hash segment is itself intact; only this establishes that it describes
/// the data.
fn verify_block_hashes(
    stream_arn: &Arn,
    stream: &ImageStream,
    blocks: &BlockDigests,
    volume: &mut dyn Volume,
    mapping: NameMapping,
    session: &mut Session,
) {
    let volume_arn = volume.arn().clone();
    let Some(base) = stream_arn.member_name(&volume_arn, mapping) else {
        return;
    };

    for (algorithm, suffix, computed) in &blocks.accumulators {
        let algorithm = algorithm.clone();
        let computed: &Vec<u8> = computed;

        // Block hashes are per bevy: one segment per bevy, each holding that
        // bevy's chunk digests back to back. Ask which exist rather than
        // probing for one name per bevy.
        let names = block_hash_segments(volume, &base, suffix);
        if names.is_empty() {
            continue;
        }

        let mut recorded = Vec::new();
        for name in &names {
            match volume.read_segment(name) {
                Ok(bytes) => recorded.extend_from_slice(&bytes),
                Err(error) => {
                    session.note(format!(
                        "block hashes for stream {stream_arn} could not be read \
                         from {name}: {error}"
                    ));
                    return;
                }
            }
        }

        // The digest's real byte width, from the algorithm itself.
        //
        // **This was a hardcoded 16 for MD5 and 20 for everything else**, which
        // was true only while block hashing was fixed to MD5 and SHA-1. Phase
        // 10 made the algorithm follow `--hash`, and a SHA-512 segment was then
        // divided by 20: a 4,096-byte segment holding 64 digests was reported
        // as 204, and `first_difference` would have named the wrong chunk on a
        // mismatch.
        //
        // An algorithm with no known length is skipped rather than guessed. A
        // wrong width turns a real corruption into a wrong chunk number, which
        // is worse than declining to localize it.
        let Some(width) = algorithm.hex_length().map(|hex| hex / 2) else {
            session.note(format!(
                "block hashes for stream {stream_arn} are recorded in {algorithm},                  whose digest length this build does not know; the sequence was                  not compared"
            ));
            continue;
        };
        let stored_hash = StoredHash {
            algorithm: algorithm.clone(),
            hex: to_hex(&recorded),
            predicate: format!("blockHash.{suffix}"),
        };

        let outcome = if recorded == *computed {
            Outcome::Match
        } else {
            Outcome::Mismatch
        };

        // Every recorded chunk digest is compared, not a sample: the equality
        // above is over the whole concatenated sequence. The count is what the
        // summary totals, so it is carried as a number beside the text.
        let chunk_count = recorded.len() / width;

        session.push(HashCheck {
            subject: stream_arn.clone(),
            role: ObjectRole::BlockHashes,
            predicate: format!("blockHash.{suffix}"),
            algorithm,
            coverage: Coverage::Block,
            expected: format!("{chunk_count} chunk digests"),
            actual: format!("{} chunk digests", computed.len() / width),
            outcome,
            digests_covered: Some(chunk_count),
        });

        // Naming the first differing chunk is what makes a mismatch actionable:
        // "chunk 47 of 121" localises the damage, "the digests differ" does not.
        if let Some(index) = first_difference(&recorded, computed, width) {
            session.note(format!(
                "the first block-hash difference for stream {stream_arn} is at \
                 chunk {index} ({}); bytes {}..{} of the stream do not match the \
                 digest recorded for them",
                stored_hash.predicate,
                index as u64 * stream.chunk_size() as u64,
                (index as u64 + 1) * stream.chunk_size() as u64
            ));
        }
    }
}

/// The index of the first differing digest, comparing digest by digest.
fn first_difference(recorded: &[u8], computed: &[u8], width: usize) -> Option<usize> {
    let count = (recorded.len() / width).min(computed.len() / width);
    for index in 0..count {
        let range = index * width..(index + 1) * width;
        if recorded.get(range.clone()) != computed.get(range) {
            return Some(index);
        }
    }
    // Equal as far as both go, but of different lengths: the first missing one.
    (recorded.len() != computed.len()).then_some(count)
}

/// Verify a `Map`'s segment digests and its composite `mapHash`.
fn verify_map(
    object: &crate::model::Aff4Object,
    volume: &mut dyn Volume,
    mapping: NameMapping,
    session: &mut Session,
) {
    let volume_arn = volume.arn().clone();

    let Some(base) = object.arn.member_name(&volume_arn, mapping) else {
        for hash in &object.hashes {
            session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Segment,
                "the map's segments are stored in another volume".to_owned(),
            ));
        }
        return;
    };

    let segments = match read_map_segments(&base, volume) {
        Ok(segments) => segments,
        Err(error) => {
            for hash in &object.hashes {
                session.push(HashCheck::from_read_error(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::Segment,
                    format!("the map's segments could not be read: {error}"),
                    &error,
                ));
            }
            return;
        }
    };

    // The map's target index names every stream it draws on. Keep those whose
    // bevy data lives in this volume — a stripe also stores its sibling's
    // block-hash segments, and those must not contribute.
    let local_streams: Vec<Arn> = String::from_utf8_lossy(&segments.idx)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(|line| Arn::parse(line, &Locus::new(session.report.source_path.clone())).ok())
        .filter(|arn| volume_holds_stream_data(volume, arn, mapping))
        .collect();

    for hash in &object.hashes {
        // Each of the four is its recorded algorithm over bytes already read. `mapHash` is over
        // the three segments concatenated — bytes, not digests.
        let (input, coverage): (Option<Vec<u8>>, Coverage) = match hash.predicate.as_str() {
            "mapPointHash" => (Some(segments.map.clone()), Coverage::Segment),
            "mapIdxHash" => (Some(segments.idx.clone()), Coverage::Segment),
            "mapPathHash" => (Some(segments.path.clone()), Coverage::Segment),
            "mapHash" => (Some(segments.concatenated()), Coverage::Composite),
            _ => (None, Coverage::Composite),
        };

        match input {
            Some(bytes) => push_digest_check(
                &object.arn,
                object.role.clone(),
                hash,
                coverage,
                &bytes,
                session,
            ),
            // `blockMapHash` is recorded on the map as well as on the image.
            //
            // Not dropped in favour of the image-side check, which covers the
            // same value only while the image can be opened. A stripe whose
            // sibling is absent has a foreign stream stubbed with no `size`, so
            // `Image::open` fails and neither copy would be checked — the
            // container reporting "N of N matched" while a digest it records
            // goes unverified. The map's copy is recomputable on its own, so
            // recompute it here rather than depending on the image path.
            None if hash.predicate == "blockMapHash" => {
                let Some(algorithm) = block_map_algorithm(&object.arn, &object.role, hash, session)
                else {
                    continue;
                };
                let map_path = records_map_path_hash(object);
                match block_map_hash_input(
                    volume,
                    mapping,
                    &local_streams,
                    &segments,
                    map_path,
                    &algorithm,
                ) {
                    Ok(input) => push_block_map_check(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        &algorithm,
                        &input,
                        session,
                    ),
                    Err(reason) => session.push(HashCheck::unreadable(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        Coverage::Composite,
                        format!("block-hash segment {reason}"),
                    )),
                }
            }
            None => session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Composite,
                format!(
                    "aff4tools has not identified what {} is computed over",
                    hash.predicate
                ),
            )),
        }
    }
}

/// A map's three segments.
struct MapSegments {
    map: Vec<u8>,
    idx: Vec<u8>,
    path: Vec<u8>,
}

impl MapSegments {
    /// `map ‖ idx ‖ mapPath` — the input to `mapHash`, in that order.
    fn concatenated(&self) -> Vec<u8> {
        let mut all = Vec::with_capacity(self.map.len() + self.idx.len() + self.path.len());
        all.extend_from_slice(&self.map);
        all.extend_from_slice(&self.idx);
        all.extend_from_slice(&self.path);
        all
    }
}

/// Read `map`, `idx`, and the optional `mapPath`.
fn read_map_segments(base: &str, volume: &mut dyn Volume) -> Result<MapSegments> {
    let map = volume.read_segment(&format!("{base}/{MAP_SEGMENT}"))?;
    let idx = volume.read_segment(&format!("{base}/{IDX_SEGMENT}"))?;

    // Absent in broken-dedupe.aff4. An absent segment hashes as empty, which is
    // what its recorded digest would have been computed over.
    let path_name = format!("{base}/{MAP_PATH_SEGMENT}");
    let path = if volume.has_segment(&path_name) {
        volume.read_segment(&path_name)?
    } else {
        Vec::new()
    };

    Ok(MapSegments { map, idx, path })
}

/// The four predicates AFF4 Standard v1.0a §6.2 defines over a map's segments.
///
/// Each is a digest of the map's own bytes, **not** of the image's content. A
/// verifier that recomputed one over the address space would report a mismatch
/// on an intact container — which is exactly what happened when these were
/// first written, because the dispatch keyed on the datatype alone and they
/// carry an ordinary `aff4:SHA512`.
pub(crate) const MAP_SEGMENT_DIGEST_PREDICATES: [&str; 4] =
    ["mapPointHash", "mapIdxHash", "mapPathHash", "mapHash"];

/// Verify one of the four digests a map records over its own segments.
///
/// `mapPointHash` covers the `map` segment, `mapIdxHash` the `idx` segment,
/// `mapPathHash` the `mapPath` segment, and `mapHash` the three concatenated in
/// that order. Confirmed against `Base-Linear.aff4`, whose recorded values this
/// construction reproduces.
fn verify_map_segment_digest(
    object: &crate::model::Aff4Object,
    image: &Image,
    volume: &mut dyn Volume,
    mapping: NameMapping,
    hash: &StoredHash,
    session: &mut Session,
) {
    let volume_arn = volume.arn().clone();

    let Some(map_base) = image.map().arn().member_name(&volume_arn, mapping) else {
        session.push(HashCheck::declined(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::Composite,
            "the map's segments are stored in another volume".to_owned(),
        ));
        return;
    };

    let segments = match read_map_segments(&map_base, volume) {
        Ok(segments) => segments,
        Err(error) => {
            session.push(HashCheck::from_read_error(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Composite,
                format!("the map's segments could not be read: {error}"),
                &error,
            ));
            return;
        }
    };

    let subject: Vec<u8> = match hash.predicate.as_str() {
        "mapPointHash" => segments.map.clone(),
        "mapIdxHash" => segments.idx.clone(),
        "mapPathHash" => segments.path.clone(),
        _ => {
            let mut whole =
                Vec::with_capacity(segments.map.len() + segments.idx.len() + segments.path.len());
            whole.extend_from_slice(&segments.map);
            whole.extend_from_slice(&segments.idx);
            whole.extend_from_slice(&segments.path);
            whole
        }
    };

    let Some(computed) = crate::hash::digest_of(&hash.algorithm, &subject) else {
        session.push(HashCheck::declined(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::Composite,
            format!("this build cannot compute {}", hash.algorithm),
        ));
        return;
    };

    session.push(HashCheck::compared(
        &object.arn,
        object.role.clone(),
        hash,
        Coverage::Composite,
        &computed,
    ));
}

/// Verify a `BlockHashes` object: the SHA512 over one block-hash segment.
fn verify_block_hash_segment(
    object: &crate::model::Aff4Object,
    volume: &mut dyn Volume,
    mapping: NameMapping,
    session: &mut Session,
) {
    let volume_arn = volume.arn().clone();

    // The object is named `…/blockhash.md5`; the segment is
    // `…/00000000.blockHash.md5`. The mapping is by algorithm suffix, since a
    // multi-bevy stream has one segment per bevy under one object.
    // Split the ARN, not its escaped member name. The object is
    // `<stream>/blockhash.<alg>`, and `<stream>` is a volume-relative ARN whose
    // own `member_name` gives the directory the segments live under. Splitting
    // the escaped string instead yields `…%2Fblockhash`, which prefix-matches
    // nothing — the bug that left every `blockHashesHash` unverified while the
    // silent `return` here hid it.
    let Some((stream_iri, suffix)) = object.arn.as_str().rsplit_once("/blockhash.") else {
        for hash in &object.hashes {
            session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Segment,
                format!(
                    "{} does not name a stream and algorithm, so the segments \
                     it covers cannot be identified",
                    object.arn
                ),
            ));
        }
        return;
    };

    let locus = Locus::new(session.report.source_path.clone());
    let Some(stream_base) = Arn::parse(stream_iri, &locus)
        .ok()
        .and_then(|stream| stream.member_name(&volume_arn, mapping))
    else {
        for hash in &object.hashes {
            session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Segment,
                "the block-hash segments are stored in another volume".to_owned(),
            ));
        }
        return;
    };

    let mut bytes = Vec::new();
    let mut found = false;
    // Already sorted into bevy order, so a multi-bevy stream concatenates in
    // address order.
    let matching = block_hash_segments(volume, &stream_base, suffix);

    for name in &matching {
        found = true;
        match volume.read_segment(name) {
            Ok(segment) => bytes.extend_from_slice(&segment),
            Err(error) => {
                let reason = format!("block-hash segment {name} could not be read: {error}");
                session.note(reason.clone());
                for hash in &object.hashes {
                    session.push(HashCheck::declined(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        Coverage::Segment,
                        reason.clone(),
                    ));
                }
                return;
            }
        }
    }

    if !found {
        for hash in &object.hashes {
            session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Segment,
                format!("no {suffix} block-hash segments are stored under {stream_base}"),
            ));
        }
        return;
    }

    for hash in &object.hashes {
        push_digest_check(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::Segment,
            &bytes,
            session,
        );
    }
}

/// Verify an image's `blockMapHash`, the root of the tree.
fn verify_image(
    object: &crate::model::Aff4Object,
    volumes: &mut crate::zip_volume_set::ZipVolumeSet,
    graph: &Graph,
    dialect: Dialect,
    locus: &Locus,
    options: VerifyOptions,
    session: &mut Session,
) {
    // The primary holds a single container's segments; the whole-image
    // traversal takes the set, which for a single container is just this one.
    let volume = volumes.primary_mut();
    let Dialect { lexicon, mapping } = dialect;

    if refused_for_ambiguous_storage(object, mapping, locus, session) {
        return;
    }

    // An AFF4-L logical image is often a `zip_segment`: its bytes are one ZIP
    // member, with no map and no ImageStream. `dream.aff4` is the simple case —
    // an 8688-byte file whose recorded MD5 and SHA-1 are digests over the
    // member exactly. Checking for this first avoids reporting "names no data
    // stream" about a container that is perfectly well formed.
    if is_zip_segment(object) && verify_zip_segment_image(object, volume, mapping, session) {
        return;
    }

    // A stream stored inside the metadata (AFF4-L v1.0-ALPHA §6.2). Checked
    // before anything that touches the volume, because the bytes are in the
    // turtle already: there is no member to find and no map to resolve.
    if object.has_resident_stream() {
        verify_resident_image(object, locus, session);
        return;
    }

    // An AFF4-L image can also declare itself an `ImageStream` on the same
    // subject: it *is* its own data stream, with no separate map. `unicode.aff4`
    // stores fourteen images this way, each `FileImage` + `Image` +
    // `ImageStream` with its own chunkSize and bevy. `ObjectRole` reports the
    // most specific type, which is `FileImage`, so without this they would fall
    // to the map path and be declined for naming no data stream.
    if declares_type(object, "ImageStream") {
        verify_stream(
            object, volume, graph, dialect, locus, options, None, session,
        );
        return;
    }

    // A folder holds no bytes. `ObjectRole::is_image` counts `FolderImage`
    // among the images — right for the listing, which reports folders — but a
    // folder has no map, no stream, and nothing to hash, so asking it for a
    // data stream is a category error. Every AFF4-L container with a folder
    // reported one "names no data stream" note per folder, on containers that
    // were perfectly well formed. Nothing is declined by returning: a folder
    // carries no `aff4:hash` to check.
    if matches!(object.role, crate::model::ObjectRole::FolderImage) {
        return;
    }

    // A file recorded without content, for the same reason a folder returns
    // above: there is nothing to read, so asking it for a data stream is a
    // category error rather than a finding.
    //
    // An acquisition that could not read a file still records that it existed,
    // with its name, times, and mode, and stores no bytes. **The completeness
    // finding is already made, and made better**, by the acquisition's own
    // SKIPPED report, which names every such path with its reason and sets
    // `acquire`'s exit code. Repeating it here as an unresolvable image
    // describes an honest record as a broken one.
    //
    // `conformance` has exempted this shape since Phase 9c
    // (`report_v21_storage_form`). `verify` did not, so the two commands
    // disagreed about the same 23 records on a real `/Library` acquisition:
    // silence from one, a 23-line note from the other. The shape is
    // unambiguous — no `aff4:size` and no digest — because a file whose bytes
    // were stored always carries both, whichever form holds them.
    //
    // Nothing is declined by returning: an object with no digests has no check
    // to decline.
    if object.size.is_none() && object.hashes.is_empty() {
        return;
    }

    // A file whose bytes are a plain member but which never declared
    // `aff4:zip_segment`. AFF4-L 2019 §3.8 requires the type; pyaff4's own
    // `unicode.aff4` omits it on `README.txt`, and without this fallback that
    // file's two recorded digests were declined although its bytes were
    // present and matched. The departure is reported by `conformance` as
    // `MissingZipSegmentType` — the leniency rule: verify the bytes anyway,
    // and record the deviation rather than ignoring it.
    if verify_zip_segment_image(object, volume, mapping, session) {
        return;
    }

    let image = match Image::open(&object.arn, volume, graph, lexicon, mapping, locus) {
        Ok(image) => image,
        Err(error) => {
            for hash in &object.hashes {
                session.push(HashCheck::declined(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    format!("the image's map could not be resolved: {error}"),
                ));
            }
            session.note(format!(
                "image {} could not be resolved to a map: {error}",
                object.arn
            ));
            return;
        }
    };

    // A discontiguous map's holes are legal but never silent: the filled bytes
    // were not recorded by the acquisition, so any digest over this image
    // covers content the spec supplied rather than content the imager measured.
    //
    // Whether one does is settled here rather than inside the note, so the note
    // can say which of the two situations this container is in.
    if let Some(deviation) = image.gap_deviation(locus, records_whole_image_digest(object)) {
        session.note(deviation.detail.clone());
    }

    // The map's own composition, which costs nothing to state: it comes from
    // the entries, not from reading the image. Stated even when no digest
    // required a traversal, because "3.8 MB stored, 252 MB described" is what
    // tells an examiner what a matching digest is a digest *of*.
    session.report.read_accounting.push(ImageAccounting {
        image: object.arn.clone(),
        accounting: ReadAccounting {
            stored: image.map().stored_bytes(),
            described: image.map().described_bytes(),
            unknown_placeholder: 0,
            gap_filled: image.map().gaps().bytes,
            gap_fill: image.map().gaps().fill.clone(),
        },
        traversed: false,
    });

    // One read, many consumers: every computable digest shares one traversal.
    //
    // No corpus container reaches this arm — each canonical image records its
    // `aff4:hash` as `^^aff4:blockMapHashSHA512`, which is built from the map's
    // own segments and takes the branch above. Containers this tool writes do
    // record plain digests over the image's bytes, so this is the path that
    // once re-read the whole image once per algorithm.
    let mut whole: Vec<&StoredHash> = Vec::new();
    for hash in &object.hashes {
        // The predicate is checked before the algorithm, because AFF4 Standard
        // v1.0a §6.2's map digests carry an ordinary `aff4:SHA512` and are told
        // apart only by the property that records them. Dispatching on the
        // datatype alone sent all four down the whole-image path and reported a
        // mismatch on an intact container.
        if MAP_SEGMENT_DIGEST_PREDICATES.contains(&hash.predicate.as_str()) {
            verify_map_segment_digest(object, &image, volume, mapping, hash, session);
            continue;
        }
        // `blockMapHash` is a composition over the map's segments and its
        // streams' block hashes, not a pass over the address space, and it
        // carries an ordinary `aff4:SHA512` datatype — so like the four above
        // it is told apart by its predicate alone.
        //
        // Reached when one subject is both the image and the map, which is the
        // form AFF4-L v1.0-ALPHA §6.3 gives a logical file. A separate `Map`
        // subject is checked by the map path instead; this arm is what stops a
        // combined subject's copy from being hashed as though it covered the
        // image's bytes, which mismatched a container whose value was right.
        if hash.predicate == "blockMapHash" {
            verify_block_map_hash(object, &image, volume, graph, mapping, hash, session);
            continue;
        }
        match &hash.algorithm {
            algorithm if algorithm.is_block_map() => {
                verify_block_map_hash(object, &image, volume, graph, mapping, hash, session);
            }
            algorithm if is_computable(algorithm) => whole.push(hash),
            algorithm => session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::WholeImage,
                format!("this build cannot compute {algorithm}"),
            )),
        }
    }
    if !whole.is_empty() {
        verify_whole_image_digests(object, &image, volumes, &whole, locus, session);
    }
}

/// Whether this object records a digest computed over the whole image.
///
/// Mirrors the dispatch in [`verify_image`]: `blockMapHash` is a construction
/// over other digests rather than a pass over the address space, so it does not
/// count — a container recording only that one has nothing covering its filled
/// gaps. An algorithm this build cannot compute does not count either: the
/// digest exists, but nothing here recomputes it, so no claim about the gap
/// bytes rests on it.
fn records_whole_image_digest(object: &crate::model::Aff4Object) -> bool {
    object.hashes.iter().any(|h| {
        !h.algorithm.is_block_map()
            // The map's own copy of the same value, which a combined
            // image-and-map subject carries under an ordinary SHA-512 datatype
            // and so is recognized by its predicate.
            && h.predicate != "blockMapHash"
            // A map segment digest covers the map, not the address space, so a
            // container recording only those has nothing covering its filled
            // gaps — the same reasoning that excludes `blockMapHash`.
            && !MAP_SEGMENT_DIGEST_PREDICATES.contains(&h.predicate.as_str())
            && is_computable(&h.algorithm)
    })
}

/// Verify an image whose streams are spread across a set of volumes.
///
/// The single-volume path cannot open a striped image at all: the sibling's
/// stream is a stub with no `size`, so `Image::open` fails before any digest is
/// reached. Here each stream is resolved against the volume describing it.
///
/// `blockMapHash` is deliberately **not** recomputed here. Its per-stripe form
/// is verified on each Map, against that volume's own local stream (decision
/// 36); the image-level value in a striped set is a different construction over
/// the stripes' digests, which Stage 6 of the striping work covers. Recomputing
/// the single-volume form against a set would produce a mismatch on a container
/// that is intact.
fn verify_image_in_set(
    object: &crate::model::Aff4Object,
    volumes: &mut crate::zip_volume_set::ZipVolumeSet,
    dialect: Dialect,
    locus: &Locus,
    _options: VerifyOptions,
    session: &mut Session,
) {
    let Dialect { lexicon, mapping } = dialect;
    let image = match Image::open_in_set(&object.arn, volumes, lexicon, mapping, locus) {
        Ok(image) => image,
        Err(error) => {
            for hash in &object.hashes {
                session.push(HashCheck::declined(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    format!("the image's map could not be resolved: {error}"),
                ));
            }
            session.note(format!(
                "image {} could not be resolved to a map: {error}",
                object.arn
            ));
            return;
        }
    };

    if let Some(deviation) = image.gap_deviation(locus, records_whole_image_digest(object)) {
        session.note(deviation.detail.clone());
    }

    session.report.read_accounting.push(ImageAccounting {
        image: object.arn.clone(),
        accounting: ReadAccounting {
            stored: image.map().stored_bytes(),
            described: image.map().described_bytes(),
            unknown_placeholder: 0,
            gap_filled: image.map().gaps().bytes,
            gap_fill: image.map().gaps().fill.clone(),
        },
        traversed: false,
    });

    // One read, many consumers. A block map hash is not a digest over the
    // image's bytes — it is built from the map's own segments — so it keeps its
    // own path. Everything computable rides a single traversal; anything this
    // build cannot compute is declined without reading at all.
    //
    // One traversal per digest would mean a 14.9 GiB set recording SHA-256 and
    // MD5 reads all of it twice at the image level.
    let mut whole: Vec<&StoredHash> = Vec::new();
    for hash in &object.hashes {
        // The AFF4 Standard v1.0a §6.2 map digests cover the map's own bytes,
        // not the image's, so they must never join the whole-image traversal —
        // they carry an ordinary `aff4:SHA512` and the predicate is what tells
        // them apart.
        //
        // Declined rather than recomputed here: a volume set's map segments
        // live in whichever part holds the map, and this path has no single
        // volume to read them from. Saying so is honest; recomputing against
        // the wrong bytes would report a mismatch on an intact set.
        if MAP_SEGMENT_DIGEST_PREDICATES.contains(&hash.predicate.as_str()) {
            session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Composite,
                "a map digest is not recomputed across a volume set".to_owned(),
            ));
            continue;
        }
        match &hash.algorithm {
            algorithm if algorithm.is_block_map() => {
                verify_striped_block_map_hash(object, volumes, mapping, hash, session);
            }
            algorithm if is_computable(algorithm) => whole.push(hash),
            algorithm => session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::WholeImage,
                format!("this build cannot compute {algorithm}"),
            )),
        }
    }
    if !whole.is_empty() {
        verify_whole_image_digests(object, &image, volumes, &whole, locus, session);
    }
}

/// `aff4:dataStream`, the predicate that says a volume declares an image.
const DATA_STREAM_IRI: &str = "http://aff4.org/Schema#dataStream";

/// An image held wholly in one volume of a set: its root is the plain
/// `blockMapHash`, not a digest over several stripes.
///
/// A volume in a set may carry an image of its own. Verifying it as though it
/// were striped is wrong in both directions — it would decline a digest that is
/// perfectly checkable, and the construction differs (pass-through rather than
/// a concatenation over stripe digests).
fn verify_single_volume_block_map_hash(
    object: &crate::model::Aff4Object,
    volumes: &mut crate::zip_volume_set::ZipVolumeSet,
    mapping: NameMapping,
    index: usize,
    hash: &StoredHash,
    algorithm: &HashAlgorithm,
    session: &mut Session,
) {
    match recompute_stripe_digests(volumes, mapping, &[index], algorithm) {
        Ok(stripes) => match stripes.first() {
            // The recorded value is the stripe's own blockMapHash directly.
            Some(stripe) => {
                let computed = to_hex(&stripe.digest);
                let outcome = if computed.eq_ignore_ascii_case(&hash.hex) {
                    Outcome::Match
                } else {
                    Outcome::Mismatch
                };
                session.push(HashCheck {
                    subject: object.arn.clone(),
                    role: object.role.clone(),
                    predicate: hash.predicate.clone(),
                    algorithm: hash.algorithm.clone(),
                    coverage: Coverage::WholeImage,
                    expected: hash.hex.clone(),
                    actual: computed,
                    outcome,
                    digests_covered: None,
                });
            }
            None => session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::WholeImage,
                "no volume in the set declares this image's map".to_owned(),
            )),
        },
        Err(reason) => session.push(HashCheck::declined(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::WholeImage,
            reason,
        )),
    }
}

/// Find the stripe order that reproduces `expected`, trying each key in turn.
///
/// Returns the matching key with its ordering and digest, plus the keys tried.
/// Separated from the reporting so the search reads as one idea: no candidate is
/// privileged, and the first that matches is the one named.
type OrderMatch<'s> = (StripeOrderKey, Vec<&'s Stripe>, String);

fn search_stripe_order<'s>(
    stripes: &'s [Stripe],
    expected: &str,
    algorithm: &HashAlgorithm,
) -> (Option<OrderMatch<'s>>, Vec<&'static str>) {
    let mut tried = Vec::new();

    for key in [
        StripeOrderKey::Filename,
        StripeOrderKey::MapArn,
        StripeOrderKey::StreamArn,
    ] {
        let mut ordered: Vec<&Stripe> = stripes.iter().collect();
        ordered.sort_by_key(|s| s.key(key));

        let input: Vec<u8> = ordered.iter().flat_map(|s| s.digest.clone()).collect();
        let Some(computed) = digest_of(algorithm, &input) else {
            break;
        };

        if computed.hex().eq_ignore_ascii_case(expected) {
            let hex = computed.hex().to_owned();
            return (Some((key, ordered, hex)), tried);
        }
        tried.push(key.describe());
    }

    (None, tried)
}

/// One stripe's recomputed `blockMapHash`, with the keys it can be ordered by.
struct Stripe {
    path: PathBuf,
    map: Arn,
    stream: Arn,
    /// The recomputed digest, raw bytes. Never the recorded value.
    digest: Vec<u8>,
}

impl Stripe {
    /// The sort key for one candidate ordering rule.
    fn key(&self, by: StripeOrderKey) -> String {
        match by {
            StripeOrderKey::Filename => self
                .path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            StripeOrderKey::MapArn => self.map.as_str().to_owned(),
            StripeOrderKey::StreamArn => self.stream.as_str().to_owned(),
        }
    }
}

/// Recompute every stripe's own `blockMapHash`, in volume order.
///
/// `algorithm` is the construction's digest, the same for every stripe and for
/// the root.
///
/// Returns `Err` with a reason when any stripe cannot be recomputed: a root
/// built from a partial set would be meaningless.
fn recompute_stripe_digests(
    volumes: &mut crate::zip_volume_set::ZipVolumeSet,
    mapping: NameMapping,
    members: &[usize],
    algorithm: &HashAlgorithm,
) -> std::result::Result<Vec<Stripe>, String> {
    let mut stripes = Vec::new();

    for &index in members {
        let path = volumes.path_at(index).to_path_buf();
        let volume_arn = volumes.arn_at(index).clone();

        let Some((map_arn, map_base)) = volumes.local_map(&volume_arn, mapping) else {
            return Err(format!("volume {volume_arn} declares no map of its own"));
        };
        let map_path = volumes
            .graph_of(&volume_arn)
            .is_some_and(|graph| graph_records_map_path_hash(graph, &map_arn));
        let Some(volume) = volumes.get_mut(&volume_arn) else {
            return Err(format!("volume {volume_arn} is no longer available"));
        };

        let segments = read_map_segments(&map_base, volume)
            .map_err(|e| format!("volume {volume_arn}'s map segments could not be read: {e}"))?;

        // This stripe's own streams only — the locality rule of decision 36.
        let local: Vec<Arn> = String::from_utf8_lossy(&segments.idx)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .filter_map(|l| Arn::parse(l, &Locus::new(path.clone())).ok())
            .filter(|arn| volume_holds_stream_data(volume, arn, mapping))
            .collect();

        let stream = local.first().cloned().unwrap_or_else(|| map_arn.clone());
        let input =
            block_map_hash_input(volume, mapping, &local, &segments, map_path, algorithm)
                .map_err(|reason| format!("volume {volume_arn}: block-hash segment {reason}"))?;

        // Raw digest bytes, never hex — the rule throughout the AFF4 tree.
        let digest = raw_digest(algorithm, &input)
            .ok_or_else(|| format!("{algorithm} is unavailable in this build"))?;

        stripes.push(Stripe {
            path,
            map: map_arn,
            stream,
            digest,
        });
    }

    Ok(stripes)
}

/// Which key produced the stripe order that matched.
///
/// Reported, never inferred silently: an order the tool guessed is part of the
/// finding, and an examiner reading "MATCH" must be able to see what was
/// assumed to get there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StripeOrderKey {
    Filename,
    MapArn,
    StreamArn,
}

impl StripeOrderKey {
    fn describe(self) -> &'static str {
        match self {
            Self::Filename => "filename order",
            Self::MapArn => "map ARN order",
            Self::StreamArn => "stream ARN order",
        }
    }
}

/// Recompute a striped image's root digest.
///
/// The construction, identified against `AFF4Std/Striped/` and documented
/// nowhere else:
///
/// ```text
/// root = H( blockMapHash₁ ‖ blockMapHash₂ ‖ … )   raw bytes
/// ```
///
/// H is the digest the recorded datatype names, as for each stripe's own
/// `blockMapHash`. The reference fixture uses SHA-512.
///
/// Two properties make this delicate.
///
/// **The inputs are recomputed, never the recorded values.** Feeding the
/// recorded per-stripe digests would make the root match even when a stripe's
/// data is damaged — the one failure this digest exists to catch. If any
/// stripe's `blockMapHash` cannot be recomputed, the root is `NotVerifiable`.
///
/// **It is order-sensitive, and the order is not recorded anywhere.** No ARN
/// sort determines it: on the reference fixture, sorting by volume ARN or
/// stream ARN gives the wrong order while filename and map ARN happen to agree.
/// That agreement is a coincidence of two samples. So the order is *inferred*
/// by trying candidate keys in turn — filename, then map ARN, then stream ARN —
/// and the key that matched is reported. When none matches, the digest is
/// declined with that stated, rather than reported as a mismatch: "we could not
/// determine the order" is not "the evidence is wrong".
fn verify_striped_block_map_hash(
    object: &crate::model::Aff4Object,
    volumes: &mut crate::zip_volume_set::ZipVolumeSet,
    mapping: NameMapping,
    hash: &StoredHash,
    session: &mut Session,
) {
    let Some(algorithm) = block_map_algorithm(&object.arn, &object.role, hash, session) else {
        return;
    };

    // Only the volumes that actually declare this image are its stripes.
    //
    // A set may hold a volume carrying an image of its own alongside the shared
    // one — and an image declared by a single volume is not striped at all: its
    // root is the ordinary single-volume `blockMapHash`, not a digest over
    // several. Treating every volume as a stripe of every image produced a
    // spurious "the stripe order is not recorded" decline on a container that
    // verifies cleanly when opened alone.
    let declaring: Vec<usize> = (0..volumes.len())
        .filter(|&i| {
            volumes
                .graph_at(i)
                .object(object.arn.as_str(), DATA_STREAM_IRI)
                .is_some()
        })
        .collect();

    if declaring.len() <= 1 {
        // Not striped. The single-volume path already knows this construction,
        // and it is a different one — pass-through, not a concatenation.
        let index = declaring.first().copied().unwrap_or(PRIMARY);
        verify_single_volume_block_map_hash(
            object, volumes, mapping, index, hash, &algorithm, session,
        );
        return;
    }

    // Recompute each stripe's blockMapHash from its own segments.
    let stripes = match recompute_stripe_digests(volumes, mapping, &declaring, &algorithm) {
        Ok(stripes) => stripes,
        Err(reason) => {
            session.push(HashCheck::declined(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::WholeImage,
                reason,
            ));
            return;
        }
    };

    // Try each ordering key in turn. The first that matches wins, and is named.
    let (matched, tried) = search_stripe_order(&stripes, &hash.hex, &algorithm);
    if let Some((key, ordered, computed)) = matched {
        session.note(format!(
            "the striped image's blockMapHash matched with the stripes in \
             {} ({}); this order is inferred, not recorded in the container",
            key.describe(),
            ordered
                .iter()
                .filter_map(|s| s.path.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        session.push(HashCheck {
            subject: object.arn.clone(),
            role: object.role.clone(),
            predicate: hash.predicate.clone(),
            algorithm: hash.algorithm.clone(),
            coverage: Coverage::WholeImage,
            expected: hash.hex.clone(),
            actual: computed,
            outcome: Outcome::Match,
            digests_covered: None,
        });
        return;
    }

    // No ordering matched — which has two very different causes, and reporting
    // the wrong one would be a false statement about the evidence either way.
    //
    // If every stripe's own `blockMapHash` matched its recorded value, the
    // stripes are individually intact and only their *order* is in question.
    // That is a limitation of this build, not a finding: decline it.
    //
    // If some stripe's `blockMapHash` did **not** match, the inputs to the root
    // are known-bad, so no permutation of them could ever reproduce it. Calling
    // that "order undeterminable" would bury a real integrity failure behind a
    // tooling caveat. Report the mismatch, under the order named.
    let stripes_intact = session
        .report
        .checks
        .iter()
        .filter(|c| c.predicate == "blockMapHash")
        .all(|c| c.outcome == Outcome::Match);

    if stripes_intact {
        session.push(HashCheck::declined(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::WholeImage,
            format!(
                "every stripe verified individually, but the order they combine \
                 in is not recorded in the container and none of the orders \
                 tried ({}) reproduced this digest. Pass the folder holding \
                 them with --multi-part, named in acquisition order",
                tried.join(", ")
            ),
        ));
        return;
    }

    let input: Vec<u8> = stripes.iter().flat_map(|s| s.digest.clone()).collect();
    let computed = digest_of(&algorithm, &input);

    session.note(
        "the striped image's blockMapHash could not match: at least one \
         stripe's own blockMapHash did not match its recorded value, so the \
         inputs to this digest are already known to differ"
            .to_owned(),
    );
    session.push(HashCheck {
        subject: object.arn.clone(),
        role: object.role.clone(),
        predicate: hash.predicate.clone(),
        algorithm: hash.algorithm.clone(),
        coverage: Coverage::WholeImage,
        expected: hash.hex.clone(),
        actual: computed.map_or_else(String::new, |d| d.hex().to_owned()),
        outcome: Outcome::Mismatch,
        digests_covered: None,
    });
}

/// Verify the digests recorded on a volume.
///
/// No AFF4 document defines a digest on a volume: v1.0a §6.1 places the
/// linear hash on the `Image`. Evimetry 3.2.6 records the image's linear
/// SHA-256 on the `ZipVolume` instead, and on the one sample available it
/// covers the whole image, stored and described, not the stream's stored
/// bytes. So a volume's `aff4:hash` is checked as a whole-image digest when
/// that choice is forced by the data: one volume describing exactly one image.
/// Anything else is declined with the reason, never guessed at; a volume
/// describing several images gives no way to tell which one is meant.
fn verify_volume_hashes(
    volume: &crate::model::Aff4Object,
    objects: &[crate::model::Aff4Object],
    container: &mut crate::container::Container,
    graph: &Graph,
    dialect: Dialect,
    locus: &Locus,
    session: &mut Session,
) {
    let mut linear: Vec<&StoredHash> = Vec::new();
    for hash in &volume.hashes {
        if hash.predicate != "hash" {
            session.push(HashCheck::declined(
                &volume.arn,
                volume.role.clone(),
                hash,
                Coverage::Unidentified,
                format!("unknown digest {} on a volume", hash.predicate),
            ));
        } else if !is_computable(&hash.algorithm) {
            session.push(HashCheck::declined(
                &volume.arn,
                volume.role.clone(),
                hash,
                Coverage::WholeImage,
                format!("this build cannot compute {}", hash.algorithm),
            ));
        } else {
            linear.push(hash);
        }
    }
    if linear.is_empty() {
        return;
    }

    let decline_all = |reason: String, session: &mut Session| {
        for hash in &linear {
            session.push(HashCheck::declined(
                &volume.arn,
                volume.role.clone(),
                hash,
                Coverage::WholeImage,
                reason.clone(),
            ));
        }
    };

    let image_object = match volume_hash_image(objects, container) {
        Ok(image) => image,
        Err(reason) => {
            decline_all(reason, session);
            return;
        }
    };

    let Dialect { lexicon, mapping } = dialect;
    let image = match Image::open(
        &image_object.arn,
        container.volumes_mut().primary_mut(),
        graph,
        lexicon,
        mapping,
        locus,
    ) {
        Ok(image) => image,
        Err(error) => {
            decline_all(
                format!(
                    "image {} could not be resolved to a map: {error}",
                    image_object.arn
                ),
                session,
            );
            return;
        }
    };

    session.note(format!(
        "the volume's aff4:hash was checked as a digest of the whole of image {}, \
         the only image the volume describes; no AFF4 document defines a digest \
         on a volume",
        image_object.arn
    ));
    session.progress.on(Progress::ObjectStarted {
        arn: &volume.arn,
        role: &volume.role,
        total_bytes: Some(image.size()),
    });
    verify_whole_image_digests(
        volume,
        &image,
        container.volumes_mut(),
        &linear,
        locus,
        session,
    );
    session
        .progress
        .on(Progress::ObjectFinished { arn: &volume.arn });
}

/// The one image a volume's `aff4:hash` can cover, or why there is none.
///
/// See [`verify_volume_hashes`]: a single volume describing exactly one image
/// that is not a folder.
fn volume_hash_image<'o>(
    objects: &'o [crate::model::Aff4Object],
    container: &crate::container::Container,
) -> std::result::Result<&'o crate::model::Aff4Object, String> {
    if !container.volumes().is_single() {
        return Err(format!(
            "no AFF4 document defines aff4:hash on a volume, and in a set of {} \
             volumes nothing shows which bytes it covers",
            container.volumes().len()
        ));
    }
    let images: Vec<&crate::model::Aff4Object> = objects
        .iter()
        .filter(|o| {
            o.role.is_image()
                && !matches!(o.role, ObjectRole::FolderImage)
                && !declares_type(o, "Folder")
        })
        .collect();
    match images.as_slice() {
        [image] => Ok(image),
        _ => Err(format!(
            "no AFF4 document defines aff4:hash on a volume; it is checked as a \
             whole-image digest only when the volume describes exactly one image, \
             and this one describes {}",
            images.len()
        )),
    }
}

/// Every plain digest over an image's bytes, in one traversal.
///
/// One read, many consumers: decompressing the image is what this costs, and
/// the algorithms riding along are nearly free. Each digest once drove its own
/// full pass, so a 14.9 GiB set recording SHA-256 and MD5 read all of it twice.
///
/// Reads through [`Image::read_from_set_parallel`], the path `export` writes
/// from, so a digest that matches here vouches for the bytes `export` writes.
/// A single container is a set of one.
fn verify_whole_image_digests(
    object: &crate::model::Aff4Object,
    image: &Image,
    volumes: &mut crate::zip_volume_set::ZipVolumeSet,
    hashes: &[&StoredHash],
    locus: &Locus,
    session: &mut Session,
) {
    let algorithms: Vec<HashAlgorithm> = hashes.iter().map(|h| h.algorithm.clone()).collect();
    let (mut digest_hasher, plan) = budgeted_hasher(&algorithms);

    let progress = &mut *session.progress;
    let arn = object.arn.clone();
    let total = Some(image.size());
    let mut done: u64 = 0;

    let read = image.read_from_set_parallel(
        volumes,
        plan,
        &mut |bytes| {
            digest_hasher.update(bytes);
            done += bytes.len() as u64;
            progress.on(Progress::Bytes {
                arn: &arn,
                done,
                total,
            });
            Ok(())
        },
        locus,
    );

    match read {
        Ok(accounting) => {
            // One entry per image, not one per algorithm. This runs once for
            // each recorded digest, so without the retain a two-digest image
            // reported its accounting twice — three times beside the
            // map-derived line — and an examiner saw the same ARN listed
            // repeatedly with nothing to distinguish the copies. Mirrors the
            // single-volume path, which has always deduplicated this way.
            //
            // Keyed by the image traversed rather than by the subject recording
            // the digest: a volume's `aff4:hash` covers an image it does not
            // name, and its traversal replaces that image's entry.
            session
                .report
                .read_accounting
                .retain(|e| e.image.as_str() != image.arn().as_str());
            session.report.read_accounting.push(ImageAccounting {
                image: image.arn().clone(),
                accounting,
                traversed: true,
            });
            // Matched by algorithm, never by position: `finish` may reorder
            // or omit one this build cannot compute.
            let digests = digest_hasher.finish();
            for hash in hashes {
                match digests.iter().find(|d| d.algorithm() == &hash.algorithm) {
                    Some(computed) => session.push(HashCheck::compared(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        Coverage::WholeImage,
                        computed,
                    )),
                    None => session.push(HashCheck::declined(
                        &object.arn,
                        object.role.clone(),
                        hash,
                        Coverage::WholeImage,
                        format!("this build cannot compute {}", hash.algorithm),
                    )),
                }
            }
        }
        // One failed read now covers every digest that traversal served, so it
        // fans out to a finding for each. Collapsing them into one would report
        // fewer problems than the container actually has.
        Err(error) => {
            for hash in hashes {
                session.push(HashCheck::from_read_error(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    format!("the image could not be read: {error}"),
                    &error,
                ));
            }
        }
    }
}

/// Whether an object declares the given type, by local name.
///
/// v1.0a §2.1 requires multiple `rdf:type` values, and [`ObjectRole`] reports
/// only the most specific — so a `FileImage` that is also an `ImageStream` needs
/// the full list to be read, not the role.
fn declares_type(object: &crate::model::Aff4Object, name: &str) -> bool {
    object.types.iter().any(|iri| {
        let iri: &str = iri;
        let local = iri.rsplit_once(['#', '/']).map_or(iri, |(_, n)| n);
        local == name
    })
}

/// Whether an object declares itself a ZIP segment (AFF4-L).
fn is_zip_segment(object: &crate::model::Aff4Object) -> bool {
    declares_type(object, "zip_segment") || declares_type(object, "ZipSegment")
}

/// Verify a logical image whose bytes are one ZIP member.
///
/// Returns whether the member was found. A `false` return means the object
/// declares itself a ZIP segment but names no member of this volume, so the
/// caller falls through to the map path rather than reporting a failure here.
fn verify_zip_segment_image(
    object: &crate::model::Aff4Object,
    volume: &mut dyn Volume,
    mapping: NameMapping,
    session: &mut Session,
) -> bool {
    let volume_arn = volume.arn().clone();
    let Some(member) = object.arn.member_name(&volume_arn, mapping) else {
        return false;
    };

    // `member_name` escapes the path per v1.0a §5.1, but pyaff4 writes logical
    // segment names unescaped where the characters are already legal —
    // `dream.aff4` stores `/test_images/AFF4-L/dream.txt` verbatim. Both
    // spellings are tried rather than assuming one, since either produces a
    // container the corpus contains.
    //
    // The fallback is confined to the escaped mapping. Under AFF4-L
    // v1.0-ALPHA §1.2 nothing was escaped on the way in, so there is no second
    // spelling to try — and unescaping anyway would turn a `%25` that is part
    // of a name into a literal `%`, resolving to a member that is not this
    // object's.
    let name = if volume.has_segment(&member) {
        member
    } else if mapping == NameMapping::Escaped {
        let unescaped = crate::arn::unescape(&member);
        if volume.has_segment(&unescaped) {
            unescaped
        } else {
            return false;
        }
    } else {
        return false;
    };

    let bytes = match volume.read_segment(&name) {
        Ok(bytes) => bytes,
        Err(error) => {
            for hash in &object.hashes {
                session.push(HashCheck::from_read_error(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    format!("segment {name} could not be read: {error}"),
                    &error,
                ));
            }
            return true;
        }
    };

    // A logical image is stored whole: every byte comes off the member, none is
    // described.
    session.report.read_accounting.push(ImageAccounting {
        image: object.arn.clone(),
        accounting: ReadAccounting {
            stored: bytes.len() as u64,
            described: 0,
            unknown_placeholder: 0,
            gap_filled: 0,
            gap_fill: None,
        },
        traversed: true,
    });

    // **Segment bytes count toward the run's progress.** The estimate's
    // denominator includes them — `estimate_segment_stored` adds every ZIP
    // segment's uncompressed size — so a path that read them without saying so
    // left the meter measuring streams against a total covering everything.
    //
    // On a logical acquisition that is most of the run: 130,441 of 130,503
    // files were segments, the bar advanced only while one of the seven streams
    // was being read, and it stopped at 43% having verified every byte. Whole
    // rather than incremental, because a segment is read in one call and there
    // is no intermediate state to report.
    session.progress.on(Progress::Bytes {
        arn: &object.arn,
        done: bytes.len() as u64,
        total: Some(bytes.len() as u64),
    });

    for hash in &object.hashes {
        push_digest_check(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::WholeImage,
            &bytes,
            session,
        );
    }

    true
}

/// Whether this file image was refused for naming two storage forms.
///
/// AFF4-L v1.0-ALPHA §6 gives one form per stream. A subject naming two says
/// its bytes are in two places without saying which is authoritative, and
/// reading either would produce a digest result computed on bytes that may not
/// be this stream's — a clean report over the wrong data, which is worse than
/// declining to read at all.
///
/// Only ambiguity is refused. A form that names *no* bytes falls through to the
/// paths that look for it, each of which reports what it could not find;
/// `conformance` names both cases as AFF4-L v1.0-ALPHA §6 deviations.
///
/// Confined to the generation that clause governs, which is the one mapping
/// ARNs to member names literally. An AFF4-L 2019 container is placed by its own
/// rules and is not measured against AFF4-L v1.0-ALPHA §6.
fn refused_for_ambiguous_storage(
    object: &crate::model::Aff4Object,
    mapping: NameMapping,
    locus: &Locus,
    session: &mut Session,
) -> bool {
    if !matches!(object.role, crate::model::ObjectRole::FileImage)
        || mapping != NameMapping::Literal
    {
        return false;
    }

    let types: Vec<&str> = object.types.iter().map(|t| &**t).collect();
    let Err(error) = crate::storage_form::storage_form_of_with_reference(
        &types,
        object.has_resident_stream(),
        object.has_stream_reference(),
        locus,
    ) else {
        return false;
    };
    if !error.to_string().contains("ambiguous") {
        return false;
    }

    for hash in &object.hashes {
        session.push(HashCheck::declined(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::WholeImage,
            format!("the stream's storage form is ambiguous: {error}"),
        ));
    }
    session.note(format!(
        "image {} declares more than one storage form, so its bytes were not \
         read: {error}",
        object.arn
    ));
    true
}

/// Verify a stream stored inside the metadata (AFF4-L v1.0-ALPHA §6.2).
///
/// The bytes are the decoded `aff4l:dataStream` literal, so nothing is read
/// from the volume. AFF4-L v1.0-ALPHA §6.2 permits such a stream to record no
/// digests of its own, "relying on the Metadata Integrity Hash for integrity" —
/// so an object with no `aff4:hash` is complete as it stands, not a stream
/// whose digests are missing.
fn verify_resident_image(object: &crate::model::Aff4Object, locus: &Locus, session: &mut Session) {
    let bytes = match object.resident_bytes(locus) {
        Ok(Some(bytes)) => bytes,
        // `has_resident_stream` was true, so this arm is unreachable in
        // practice. Returning rather than asserting keeps a future change to
        // either function from turning a mismatch into a panic.
        Ok(None) => return,
        Err(error) => {
            for hash in &object.hashes {
                session.push(HashCheck::declined(
                    &object.arn,
                    object.role.clone(),
                    hash,
                    Coverage::WholeImage,
                    format!("the in-metadata storage stream could not be decoded: {error}"),
                ));
            }
            session.note(format!(
                "image {} declares an in-metadata storage stream that could \
                 not be decoded: {error}",
                object.arn
            ));
            return;
        }
    };

    // Every byte is stored, in the turtle rather than in a member. None is
    // described, so the accounting matches the ZIP segment case.
    session.report.read_accounting.push(ImageAccounting {
        image: object.arn.clone(),
        accounting: ReadAccounting {
            stored: bytes.len() as u64,
            described: 0,
            unknown_placeholder: 0,
            gap_filled: 0,
            gap_fill: None,
        },
        traversed: true,
    });

    for hash in &object.hashes {
        push_digest_check(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::WholeImage,
            &bytes,
            session,
        );
    }
}

/// The `blockMapHash` input: block-hash digests, then the three map digests.
///
/// One function so the map-side and image-side checks cannot drift apart.
/// `streams` must already be filtered to those whose bevy data this volume
/// holds — see [`volume_holds_stream_data`]; passing a foreign stream here
/// produces a digest that will not match anything.
///
/// `algorithm` is the construction's digest, from
/// [`HashAlgorithm::block_map_construction`]; every inner digest uses it.
///
/// `map_path` says whether the map records `mapPathHash`. Only then is there a
/// `mapPathHash` term: v1.0a §6.2 brackets it, v1.0a §6.3 makes `mapPath`
/// optional, and v1.0a §6.2's own example omits it. Whether a `mapPath`
/// segment exists does not decide this; an absent one would otherwise
/// contribute the digest of empty input, which no independent writer does.
///
/// Returns `Err(reason)` naming the segment that could not be read.
fn block_map_hash_input(
    volume: &mut dyn Volume,
    mapping: NameMapping,
    streams: &[Arn],
    segments: &MapSegments,
    map_path: bool,
    algorithm: &HashAlgorithm,
) -> std::result::Result<Vec<u8>, String> {
    let digest = |bytes: &[u8]| {
        raw_digest(algorithm, bytes)
            .ok_or_else(|| format!("{algorithm} is unavailable in this build"))
    };
    let volume_arn = volume.arn().clone();
    let mut input: Vec<u8> = Vec::new();

    for stream in streams {
        let Some(base) = stream.member_name(&volume_arn, mapping) else {
            continue;
        };
        for suffix in BLOCK_HASH_ORDER {
            let names = block_hash_segments(volume, &base, suffix);
            if names.is_empty() {
                continue;
            }
            let mut bytes = Vec::new();
            for name in &names {
                match volume.read_segment(name) {
                    Ok(segment) => bytes.extend_from_slice(&segment),
                    Err(error) => return Err(format!("{name} could not be read: {error}")),
                }
            }
            input.extend_from_slice(&digest(&bytes)?);
        }
    }

    input.extend_from_slice(&digest(&segments.map)?);
    input.extend_from_slice(&digest(&segments.idx)?);
    if map_path {
        input.extend_from_slice(&digest(&segments.path)?);
    }
    Ok(input)
}

/// Whether a map records `mapPathHash`, which decides whether `blockMapHash`
/// has a `mapPathHash` term. See [`block_map_hash_input`].
fn records_map_path_hash(map: &crate::model::Aff4Object) -> bool {
    map.hashes.iter().any(|h| h.predicate == "mapPathHash")
}

/// [`records_map_path_hash`] for a map known only by its ARN.
///
/// Matched by local name, as [`verify_metadata_hash`] matches `hash`, so the
/// pre-standard namespace is recognized too.
fn graph_records_map_path_hash(graph: &Graph, map: &Arn) -> bool {
    graph.statements_for(map.as_str()).iter().any(|statement| {
        statement
            .predicate
            .rsplit_once(['#', '/'])
            .is_some_and(|(_, name)| name == "mapPathHash")
    })
}

/// Recompute `blockMapHash`: one digest over raw digests concatenated.
///
/// The digest is SHA-512 or SHA-256, named by the recorded datatype; see
/// [`HashAlgorithm::block_map_construction`]. The order is `hashOrderingMap` — MD5, SHA1, SHA256, SHA512, Blake2b — for
/// the block-hash segments, then `mapPointHash`, `mapIdxHash`, and
/// `mapPathHash` when the map records one.
/// Metadata order is not the order; nor is alphabetical.
///
/// The count is one digest per block-hash segment *present for a local
/// stream*, plus the three map digests — not a fixed five. A container
/// recording all five algorithms contributes eight inputs.
fn verify_block_map_hash(
    object: &crate::model::Aff4Object,
    image: &Image,
    volume: &mut dyn Volume,
    graph: &Graph,
    mapping: NameMapping,
    hash: &StoredHash,
    session: &mut Session,
) {
    let Some(algorithm) = block_map_algorithm(&object.arn, &object.role, hash, session) else {
        return;
    };
    let volume_arn = volume.arn().clone();

    let Some(map_base) = image.map().arn().member_name(&volume_arn, mapping) else {
        session.push(HashCheck::declined(
            &object.arn,
            object.role.clone(),
            hash,
            Coverage::Composite,
            "the map's segments are stored in another volume".to_owned(),
        ));
        return;
    };

    let segments = match read_map_segments(&map_base, volume) {
        Ok(segments) => segments,
        Err(error) => {
            session.push(HashCheck::from_read_error(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Composite,
                format!("the map's segments could not be read: {error}"),
                &error,
            ));
            return;
        }
    };

    // Only streams whose bevy data this volume holds. A stripe stores its
    // sibling's block-hash segments too, and including those does not match.
    let local: Vec<Arn> = image
        .streams()
        .iter()
        .filter(|s| volume_holds_stream_data(volume, s.arn(), mapping))
        .map(|s| s.arn().clone())
        .collect();

    let map_path = graph_records_map_path_hash(graph, image.map().arn());
    let input = match block_map_hash_input(volume, mapping, &local, &segments, map_path, &algorithm)
    {
        Ok(input) => input,
        Err(reason) => {
            session.push(HashCheck::unreadable(
                &object.arn,
                object.role.clone(),
                hash,
                Coverage::Composite,
                format!("block-hash segment {reason}"),
            ));
            return;
        }
    };

    push_block_map_check(
        &object.arn,
        object.role.clone(),
        hash,
        &algorithm,
        &input,
        session,
    );
}

/// The digest a recorded `blockMapHash` is built with, or a declined check.
///
/// Read from the recorded datatype, never assumed. A datatype for which AFF4
/// Standard v1.0a §6.2 defines no construction is declined with that stated:
/// recomputing with some other digest would report a mismatch the evidence
/// does not contain.
fn block_map_algorithm(
    subject: &Arn,
    role: &ObjectRole,
    hash: &StoredHash,
    session: &mut Session,
) -> Option<HashAlgorithm> {
    let algorithm = hash.algorithm.block_map_construction();
    if algorithm.is_none() {
        session.push(HashCheck::declined(
            subject,
            role.clone(),
            hash,
            Coverage::Composite,
            format!(
                "a block map hash recorded as {} has no construction in AFF4 \
                 Standard v1.0a §6.2, which allows SHA-512 or SHA-256",
                hash.algorithm
            ),
        ));
    }
    algorithm
}

/// Compare a recomputed `blockMapHash` against its recorded value.
///
/// The recorded datatype may be `blockMapHashSHA512` while the value itself is
/// a SHA-512, computed here with `algorithm`. Comparing hex directly rather
/// than through `Digest::matches` keeps that datatype distinction intact
/// instead of relabelling the computed digest to make it pass.
fn push_block_map_check(
    subject: &Arn,
    role: ObjectRole,
    hash: &StoredHash,
    algorithm: &HashAlgorithm,
    input: &[u8],
    session: &mut Session,
) {
    match digest_of(algorithm, input) {
        Some(computed) => {
            let outcome = if computed.hex().eq_ignore_ascii_case(&hash.hex) {
                Outcome::Match
            } else {
                Outcome::Mismatch
            };
            session.push(HashCheck {
                subject: subject.clone(),
                role,
                predicate: hash.predicate.clone(),
                algorithm: hash.algorithm.clone(),
                coverage: Coverage::Composite,
                expected: hash.hex.clone(),
                actual: computed.hex().to_owned(),
                outcome,
                digests_covered: None,
            });
        }
        None => session.push(HashCheck::declined(
            subject,
            role,
            hash,
            Coverage::Composite,
            format!("{algorithm} is unavailable in this build"),
        )),
    }
}

/// Block-hash algorithm suffixes in `hashOrderingMap` order.
const BLOCK_HASH_ORDER: [&str; 5] = ["md5", "sha1", "sha256", "sha512", "blake2b"];

/// Compute a digest over `bytes` and compare it against a recorded hash.
fn push_digest_check(
    subject: &Arn,
    role: ObjectRole,
    hash: &StoredHash,
    coverage: Coverage,
    bytes: &[u8],
    session: &mut Session,
) {
    match digest_of(&hash.algorithm, bytes) {
        Some(computed) => {
            session.push(HashCheck::compared(
                subject, role, hash, coverage, &computed,
            ));
        }
        None => session.push(HashCheck::declined(
            subject,
            role,
            hash,
            coverage,
            format!("this build cannot compute {}", hash.algorithm),
        )),
    }
}

/// The digest of `bytes`, as raw bytes, or [`None`] if this build cannot
/// compute `algorithm`.
fn raw_digest(algorithm: &HashAlgorithm, bytes: &[u8]) -> Option<Vec<u8>> {
    digest_of(algorithm, bytes).map(|d| hex_to_bytes(d.hex()))
}

/// Decode a lowercase hex string back to bytes.
fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

/// Render bytes as lowercase hex.
fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn arn(text: &str) -> Arn {
        Arn::parse(text, &Locus::new("/x.aff4")).unwrap()
    }

    fn stored(predicate: &str, algorithm: HashAlgorithm, hex: &str) -> StoredHash {
        StoredHash {
            algorithm,
            hex: hex.to_owned(),
            predicate: predicate.to_owned(),
        }
    }

    fn quiet_session(progress: &mut dyn ProgressObserver) -> Session<'_> {
        Session {
            report: VerificationReport {
                source_path: "/x.aff4".into(),
                checks: Vec::new(),
                read_accounting: Vec::new(),
                notes: Vec::new(),
                block_hashes_verified: false,
            },
            progress,
        }
    }

    fn block(per_chunk: HashAlgorithm, digest: HashAlgorithm, byte: u8) -> BlockHashesHash {
        BlockHashesHash {
            per_chunk,
            digest,
            bytes: vec![byte],
        }
    }

    /// Recorded stream digests, then block-hash digests, then index digests,
    /// each group in MD5, SHA-1, SHA-256, SHA-512, `Blake2b` order whatever
    /// order the inputs arrive in.
    #[test]
    fn image_stream_hash_input_orders_each_group() {
        let sha1 = stored("hash", HashAlgorithm::Sha1, "02");
        let md5 = stored("hash", HashAlgorithm::Md5, "01");
        let blocks = [
            block(HashAlgorithm::Sha1, HashAlgorithm::Sha512, 0x12),
            block(HashAlgorithm::Md5, HashAlgorithm::Sha512, 0x11),
            block(HashAlgorithm::Md5, HashAlgorithm::Md5, 0x10),
        ];
        let index = [
            (HashAlgorithm::Sha512, vec![0x22]),
            (HashAlgorithm::Md5, vec![0x21]),
        ];

        let input = image_stream_hash_input(&[&sha1, &md5], &blocks, &index).unwrap();
        assert_eq!(input, vec![0x01, 0x02, 0x10, 0x11, 0x12, 0x21, 0x22]);
    }

    /// A recorded stream digest outside the five is left out rather than
    /// refused: the writer leaves it out.
    #[test]
    fn image_stream_hash_input_leaves_out_other_stream_algorithms() {
        let sha3 = stored("hash", HashAlgorithm::Sha3_256, "ff");
        let md5 = stored("hash", HashAlgorithm::Md5, "01");
        let input = image_stream_hash_input(&[&sha3, &md5], &[], &[]).unwrap();
        assert_eq!(input, vec![0x01]);
    }

    /// Two values under one algorithm leave the input ambiguous, so the check
    /// is declined rather than built from either. The same value twice is not
    /// ambiguous.
    #[test]
    fn image_stream_hash_input_refuses_conflicting_recorded_values() {
        let first = stored("hash", HashAlgorithm::Md5, "01");
        let same = stored("hash", HashAlgorithm::Md5, "01");
        let other = stored("hash", HashAlgorithm::Md5, "02");

        assert_eq!(
            image_stream_hash_input(&[&first, &same], &[], &[]).unwrap(),
            vec![0x01]
        );
        let reason = image_stream_hash_input(&[&first, &other], &[], &[]).unwrap_err();
        assert!(reason.contains("two different"), "{reason}");
    }

    /// A recorded digest that is not hex is refused, never decoded around.
    #[test]
    fn image_stream_hash_input_refuses_a_recorded_value_that_is_not_hex() {
        for hex in ["0g", "+a", "abc", ""] {
            let hash = stored("hash", HashAlgorithm::Md5, hex);
            assert!(
                image_stream_hash_input(&[&hash], &[], &[]).is_err(),
                "{hex:?} must be refused"
            );
        }
        assert_eq!(decode_hex("A0ff"), Some(vec![0xa0, 0xff]));
    }

    /// One digest per distinct algorithm, and none for an algorithm the
    /// construction does not admit.
    #[test]
    fn index_digests_dedupe_and_refuse_other_algorithms() {
        let digests =
            index_digests(b"", &[&HashAlgorithm::Sha256, &HashAlgorithm::Sha256]).unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(to_hex(&digests[0].1)[..16], *"e3b0c44298fc1c14");

        assert!(index_digests(b"", &[&HashAlgorithm::Sha3_256]).is_err());
    }

    #[test]
    fn hex_round_trips_through_bytes() {
        assert_eq!(hex_to_bytes("000fffa5"), vec![0x00, 0x0f, 0xff, 0xa5]);
        assert_eq!(to_hex(&[0x00, 0x0f, 0xff, 0xa5]), "000fffa5");
        assert_eq!(hex_to_bytes(""), Vec::<u8>::new());
    }

    /// The empty input's digest, as raw bytes — the value `raw_digest` must
    /// produce for an absent `mapPath`.
    #[test]
    fn raw_digest_is_the_digest_not_its_hex() {
        let raw = raw_digest(&HashAlgorithm::Sha512, b"").unwrap();
        assert_eq!(
            raw.len(),
            64,
            "a raw SHA-512 is 64 bytes, not 128 characters"
        );
        assert_eq!(to_hex(&raw)[..16], *"cf83e1357eefb8bd");

        let raw = raw_digest(&HashAlgorithm::Sha256, b"").unwrap();
        assert_eq!(
            raw.len(),
            32,
            "a raw SHA-256 is 32 bytes, not 64 characters"
        );
        assert_eq!(to_hex(&raw)[..16], *"e3b0c44298fc1c14");
    }

    /// A recorded block map hash is recomputed with the digest its datatype
    /// names, never a fixed one. Computing SHA-512 against a recorded SHA-256
    /// value reported a mismatch on an intact container.
    #[test]
    fn a_block_map_hash_is_compared_with_its_recorded_algorithm() {
        let input = b"digests";
        let sha256 = digest_of(&HashAlgorithm::Sha256, input).unwrap();

        for recorded in [HashAlgorithm::Sha256, HashAlgorithm::BlockMapSha256] {
            let hash = stored("blockMapHash", recorded.clone(), sha256.hex());
            let algorithm = hash.algorithm.block_map_construction().unwrap();
            let mut quiet = NoProgress;
            let mut session = quiet_session(&mut quiet);
            push_block_map_check(
                &arn("aff4://m"),
                ObjectRole::Map,
                &hash,
                &algorithm,
                input,
                &mut session,
            );
            let check = &session.report.checks[0];
            assert_eq!(check.outcome, Outcome::Match, "recorded as {recorded}");
            assert_eq!(check.actual.len(), 64, "a SHA-256 is 64 characters");
        }
    }

    /// A block map hash recorded with a datatype v1.0a §6.2 does not allow is
    /// declined, not recomputed with a substitute and reported as a mismatch.
    #[test]
    fn a_block_map_hash_in_another_algorithm_is_declined() {
        let hash = stored("blockMapHash", HashAlgorithm::Md5, "abc");
        let mut quiet = NoProgress;
        let mut session = quiet_session(&mut quiet);
        let algorithm =
            block_map_algorithm(&arn("aff4://m"), &ObjectRole::Map, &hash, &mut session);

        assert!(algorithm.is_none());
        let check = &session.report.checks[0];
        assert!(!check.outcome.was_checked());
        assert!(!check.outcome.is_mismatch());
    }

    /// `blockMapHash` concatenates raw digests; `mapHash` concatenates segment
    /// bytes. Conflating them yields a clean-looking wrong answer.
    #[test]
    fn map_hash_concatenates_bytes_not_digests() {
        let segments = MapSegments {
            map: b"MMM".to_vec(),
            idx: b"II".to_vec(),
            path: b"P".to_vec(),
        };
        assert_eq!(segments.concatenated(), b"MMMIIP".to_vec());

        // The digest-concatenation form is 3 x 64 bytes, and differs.
        let digests = [
            raw_digest(&HashAlgorithm::Sha512, &segments.map).unwrap(),
            raw_digest(&HashAlgorithm::Sha512, &segments.idx).unwrap(),
            raw_digest(&HashAlgorithm::Sha512, &segments.path).unwrap(),
        ]
        .concat();
        assert_eq!(digests.len(), 192);
        assert_ne!(
            digest_of(&HashAlgorithm::Sha512, &segments.concatenated()),
            digest_of(&HashAlgorithm::Sha512, &digests)
        );
    }

    /// hashOrderingMap order, not alphabetical and not metadata order.
    #[test]
    fn block_hash_order_is_the_reference_ordering() {
        assert_eq!(
            BLOCK_HASH_ORDER,
            ["md5", "sha1", "sha256", "sha512", "blake2b"]
        );

        let mut alphabetical = BLOCK_HASH_ORDER;
        alphabetical.sort_unstable();
        assert_ne!(
            BLOCK_HASH_ORDER, alphabetical,
            "the ordering is defined by the reference implementation, not by \
             sorting; a sorted guess would put blake2b first"
        );
    }

    /// A check that did not run must never read as a pass.
    #[test]
    fn a_declined_check_is_not_a_match() {
        let hash = stored("hash", HashAlgorithm::Sha1, "abc");
        let check = HashCheck::declined(
            &arn("aff4://s"),
            ObjectRole::ImageStream,
            &hash,
            Coverage::StoredStream,
            "no reason",
        );

        assert!(!check.outcome.was_checked());
        assert!(!check.outcome.is_mismatch());
        assert_ne!(check.outcome, Outcome::Match);
        assert!(
            check.actual.is_empty(),
            "nothing was computed, so nothing is shown"
        );
    }

    /// Comparison must require the algorithm to agree, not just the value.
    #[test]
    fn a_comparison_respects_the_algorithm() {
        let computed = digest_of(&HashAlgorithm::Sha1, b"abc").unwrap();

        let right = stored(
            "hash",
            HashAlgorithm::Sha1,
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        );
        let check = HashCheck::compared(
            &arn("aff4://s"),
            ObjectRole::ImageStream,
            &right,
            Coverage::StoredStream,
            &computed,
        );
        assert_eq!(check.outcome, Outcome::Match);

        let wrong_algorithm = StoredHash {
            algorithm: HashAlgorithm::Md5,
            ..right
        };
        let check = HashCheck::compared(
            &arn("aff4://s"),
            ObjectRole::ImageStream,
            &wrong_algorithm,
            Coverage::StoredStream,
            &computed,
        );
        assert_eq!(check.outcome, Outcome::Mismatch);
    }

    #[test]
    fn a_report_counts_matches_mismatches_and_declines_separately() {
        let hash = stored("hash", HashAlgorithm::Sha1, "abc");
        let computed = digest_of(&HashAlgorithm::Sha1, b"abc").unwrap();

        let report = VerificationReport {
            source_path: "/x.aff4".into(),
            checks: vec![
                HashCheck::compared(
                    &arn("aff4://s"),
                    ObjectRole::ImageStream,
                    &stored(
                        "hash",
                        HashAlgorithm::Sha1,
                        "a9993e364706816aba3e25717850c26c9cd0d89d",
                    ),
                    Coverage::StoredStream,
                    &computed,
                ),
                HashCheck::compared(
                    &arn("aff4://s"),
                    ObjectRole::ImageStream,
                    &hash,
                    Coverage::StoredStream,
                    &computed,
                ),
                HashCheck::declined(
                    &arn("aff4://s"),
                    ObjectRole::ImageStream,
                    &hash,
                    Coverage::StoredStream,
                    "unknown input",
                ),
            ],
            read_accounting: Vec::new(),
            notes: Vec::new(),
            block_hashes_verified: false,
        };

        assert_eq!(report.checked_count(), 2);
        assert_eq!(report.match_count(), 1);
        assert_eq!(report.not_verifiable_count(), 1);
        assert!(report.has_mismatch());
    }

    /// Block digests must be cut at chunk boundaries regardless of how the
    /// stream delivers its slices.
    #[test]
    fn block_digests_are_cut_at_chunk_boundaries() {
        let chunk_size = 100usize;
        let data: Vec<u8> = (0..250u32).map(|i| (i % 251) as u8).collect();

        // Delivered as one slice.
        let mut whole = BlockDigests::all();
        let mut carry = Vec::new();
        whole.feed(&data, chunk_size, &mut carry);
        whole.finish(&mut carry);

        // Delivered in awkward pieces that cross boundaries.
        let mut pieces = BlockDigests::all();
        let mut carry = Vec::new();
        for piece in data.chunks(37) {
            pieces.feed(piece, chunk_size, &mut carry);
        }
        pieces.finish(&mut carry);

        // However the bytes arrived, every algorithm's accumulator agrees.
        assert_eq!(whole.accumulators.len(), pieces.accumulators.len());
        for ((wa, ws, wd), (pa, ps, pd)) in
            whole.accumulators.iter().zip(pieces.accumulators.iter())
        {
            assert_eq!(wa, pa);
            assert_eq!(ws, ps);
            assert_eq!(wd, pd, "{ws} digests must not depend on slice boundaries");
        }

        let digests_of_alg = |b: &BlockDigests, suffix: &str| -> Vec<u8> {
            b.accumulators
                .iter()
                .find(|(_, s, _)| *s == suffix)
                .map(|(_, _, d)| d.clone())
                .expect("the algorithm is enabled")
        };

        // Three chunks: 100, 100, and a short 50.
        assert_eq!(digests_of_alg(&whole, "md5").len(), 3 * 16);
        assert_eq!(digests_of_alg(&whole, "sha1").len(), 3 * 20);
        assert_eq!(digests_of_alg(&whole, "sha256").len(), 3 * 32);

        // The last one is the short chunk's digest, not a padded one.
        let expected = digest_of(&HashAlgorithm::Md5, &data[200..250]).unwrap();
        assert_eq!(
            to_hex(&digests_of_alg(&whole, "md5")[32..48]),
            expected.hex()
        );
    }

    /// A mismatch must localise itself: "chunk 47" is actionable, "the digests
    /// differ" is not.
    #[test]
    fn the_first_differing_block_is_identified() {
        let a = vec![0u8; 16 * 5];
        let mut b = a.clone();
        assert_eq!(first_difference(&a, &b, 16), None);

        // A change inside the third digest.
        b[16 * 2 + 3] = 0xFF;
        assert_eq!(first_difference(&a, &b, 16), Some(2));

        // Differing counts: the first one that is missing.
        let short = vec![0u8; 16 * 3];
        assert_eq!(first_difference(&a, &short, 16), Some(3));
    }

    #[test]
    fn coverage_distinguishes_a_stream_from_an_image() {
        assert!(Coverage::StoredStream.describe().contains("stored"));
        assert!(Coverage::WholeImage.describe().contains("described"));
        assert_ne!(
            Coverage::StoredStream.describe(),
            Coverage::WholeImage.describe(),
            "a stream digest must not read as an image digest"
        );
    }
}
