//! Finding heads in a photo, so the frame can put Santa hats on them in
//! December.
//!
//! Each detector turns a photo into `Head`s: where a hat's brim should sit,
//! how wide it should be, how far it tilts and which way its tip flops. The
//! frame backend draws the hat from those numbers alone, so adding another kind
//! of subject (people, say) means adding one `HeadDetector` here, with its own
//! head template for `head_pose`, and nothing anywhere else.
//!
//! Detection runs once, when a photo is added; the heads are stored with it in
//! `album.heads`.

use image::RgbImage;
use serde::{Deserialize, Serialize};
use std::{
    env,
    error::Error,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};

use crate::head_pose::{self, Observation, Vec3};
use crate::yolo_pose::{Detection, Keypoint, PoseModel, iou};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Dog,
}

/// One head, in pixels of the image that was searched (the fitted display
/// image, so the numbers apply directly to the stored frame data).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Head {
    pub kind: Kind,
    /// Where the centre of the hat's brim goes.
    pub x: f32,
    pub y: f32,
    /// Width of the brim.
    pub width: f32,
    /// Tilt in radians, clockwise as seen; 0 is upright.
    pub roll: f32,
    /// Mirror the hat so its tip flops left instead of right.
    pub flip: bool,
    /// The detector's confidence, for the record.
    pub score: f32,
}

pub trait HeadDetector: Send + Sync {
    fn detect(&self, image: &RgbImage) -> Result<Vec<Head>, Box<dyn Error>>;
}

// --- the registry ------------------------------------------------------------

/// Where to find each model; overridable so a model can be tried without a
/// rebuild. The image's working directory is /app.
const DOG_MODEL_ENV: &str = "DOG_POSE_MODEL";
const DOG_MODEL_DEFAULT: &str = "models/dog-pose.onnx";
const TURNED_DOG_MODEL_ENV: &str = "DOG_POSE_TURNED_MODEL";
const TURNED_DOG_MODEL_DEFAULT: &str = "models/dog-pose-turned.onnx";

pub static DETECTORS: LazyLock<Detectors> = LazyLock::new(Detectors::from_env);

pub struct Detectors {
    detectors: Vec<Box<dyn HeadDetector>>,
    /// One detection at a time: the sync runs several workers, and each model
    /// run takes tens of megabytes in a container with a tight memory limit.
    one_at_a_time: Mutex<()>,
}

impl Detectors {
    fn from_env() -> Detectors {
        let mut detectors: Vec<Box<dyn HeadDetector>> = Vec::new();
        match load_optional(
            &model_path(DOG_MODEL_ENV, DOG_MODEL_DEFAULT),
            load_dog_model,
        ) {
            Some(model) => {
                let turned = load_optional(
                    &model_path(TURNED_DOG_MODEL_ENV, TURNED_DOG_MODEL_DEFAULT),
                    load_dog_model,
                );
                if turned.is_none() {
                    log::warn!("no turned dog model: dogs upside down may get misplaced hats");
                }
                detectors.push(Box::new(DogDetector { model, turned }));
            }
            None => log::warn!("no dog model: photos will be added without dog heads"),
        }
        Detectors {
            detectors,
            one_at_a_time: Mutex::new(()),
        }
    }

    /// Load the models now rather than on the first sync, so a missing or
    /// broken model shows up in the startup log.
    pub fn initialise(&self) {
        log::info!("{} head detector(s) loaded", self.detectors.len());
    }

    /// Every head any detector finds. A detector that fails is logged and
    /// skipped: hats are a decoration, never a reason to refuse a photo.
    pub fn find_heads(&self, image: &RgbImage) -> Vec<Head> {
        let _turn = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let mut heads = Vec::new();
        for detector in &self.detectors {
            match detector.detect(image) {
                Ok(found) => heads.extend(found),
                Err(e) => log::error!("(find_heads) head detection failed: {e}"),
            }
        }
        heads
    }
}

fn model_path(env_var: &str, default: &str) -> PathBuf {
    env::var(env_var)
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(default))
}

fn load_optional<T>(
    path: &Path,
    load: impl FnOnce(&Path) -> Result<T, Box<dyn Error>>,
) -> Option<T> {
    if !path.exists() {
        log::warn!("model {} not found", path.display());
        return None;
    }
    match load(path) {
        Ok(model) => {
            log::info!("loaded model {}", path.display());
            Some(model)
        }
        Err(e) => {
            log::error!("could not load model {}: {e}", path.display());
            None
        }
    }
}

// --- dogs ---------------------------------------------------------------------

/// A YOLO pose model trained on Ultralytics' dog-pose dataset (Stanford Dogs,
/// keypoints from StanfordExtra). Of its 24 keypoints these are the head; the
/// rest are legs, tail and body. The dataset labels no eyes, withers or
/// throat, so the model never reports those as visible.
mod dog_keypoints {
    pub const COUNT: usize = 24;
    pub const LEFT_EAR_BASE: usize = 14;
    pub const RIGHT_EAR_BASE: usize = 15;
    pub const NOSE: usize = 16;
    pub const CHIN: usize = 17;
    /// Each keypoint's left/right counterpart (Ultralytics' `flip_idx`).
    pub const FLIP: [usize; COUNT] = [
        6, 7, 8, 9, 10, 11, 0, 1, 2, 3, 4, 5, 12, 13, 15, 14, 16, 17, 19, 18, 21, 20, 22, 23,
    ];
}

/// Dogs the first model is less sure of than this get no hat. As low as
/// `detect_augmented` goes: the model is rarely sure of a dog curled up on a
/// sofa, and a dog also needs an ear and a face before it gets a hat.
const DOG_MIN_SCORE: f32 = 0.1;
/// A detection from each model overlapping this much is the same dog.
const SAME_DOG_ACROSS_MODELS_IOU: f32 = 0.3;
/// When the two models' hats for a dog differ in tilt by more than this, one
/// of them has the dog the wrong way up.
const MAX_TILT_DISAGREEMENT: f32 = 100.0 * std::f32::consts::PI / 180.0;
/// The turned model's hat is used for a dog the first model gives none if the
/// turned model is at least this sure of the dog.
const TURNED_MIN_SCORE: f32 = 0.3;
/// Keypoints the model thinks are less likely to be visible than this are not
/// used. Ears plainly in view often come in between 0.3 and 0.5.
const MIN_VISIBILITY: f32 = 0.3;
/// Detections overlapping this much, or heads closer than this fraction of
/// the larger brim, are the same dog.
const SAME_DOG_IOU: f32 = 0.45;
const SAME_HEAD: f32 = 0.5;

// The head as a rigid shape for `head_pose`, in units of the distance between
// the ear bases, origin midway between them. The nose and chin were fitted to
// seventy-odd photos of a mid-sized, floppy-eared dog; other breeds differ, but
// the fit only needs them roughly right.
const LEFT_EAR_AT: Vec3 = [0.5, 0.0, 0.0];
const RIGHT_EAR_AT: Vec3 = [-0.5, 0.0, 0.0];
const NOSE_AT: Vec3 = [0.0, -0.76, 1.45];
const CHIN_AT: Vec3 = [0.0, -1.12, 0.93];
/// Where the brim's centre goes: on top of the skull, about level with the
/// ear bases, so the hat is worn rather than perched.
const CROWN_AT: Vec3 = [0.0, -0.05, 0.05];
/// Brim width, in the same units.
const BRIM: f32 = 1.25;
/// Between poses that fit equally well, prefer a level head.
const PITCH_PRIOR: f32 = 0.002;
/// The model sometimes swaps a dog's left and right ears. The swapped
/// reading is used only if it fits this much better.
const SWAPPED_EARS_PENALTY: f32 = 0.002;
/// A head pointing almost straight at the camera (or away from it) shows so
/// little of its up axis that the tilt is guesswork; then the flat rule is
/// used instead.
const MIN_UP_SEEN: f32 = 0.35;
/// The tip trails behind a face turned at least this far to the side (the
/// face's direction, as seen, along the brim).
const MIN_SIDEWAYS: f32 = 0.3;
/// About where the renderer puts the tip, in brim widths to the right and up.
const TIP: (f32, f32) = (0.56, 0.78);

// The flat rule, for when the keypoints are too few for the fit.

/// Brim width relative to the distance between the ear bases, for a dog
/// facing the camera...
const BRIM_PER_EAR_SPAN: f32 = 1.2;
/// ...and for one in profile, relative to the length of the face if that gives
/// a wider brim: there the ears are close together, but the face is still long.
const BRIM_PER_FACE_LENGTH: f32 = 1.1;
/// How far above the ear bases the brim sits, relative to its width.
const BRIM_LIFT: f32 = 0.05;
/// When the ears are closer together than this fraction of the face length,
/// the dog is in profile and the line between them says little about the tilt.
const MIN_EAR_SPAN_FOR_TILT: f32 = 0.5;
/// In profile the hat sits square to the snout, but only this much of that
/// tilt is kept: the snout's angle is a rough guide to the skull's.
const PROFILE_TILT: f32 = 0.35;
/// In profile the ears are at the back of the skull, so the brim moves this
/// fraction of the way towards the face.
const PROFILE_FORWARD: f32 = 0.1;

pub struct DogDetector {
    model: PoseModel,
    /// The same kind of model, also trained on photos turned on their side
    /// and upside down (`train_dog_pose.py --rotate`), if there is one. It
    /// knows dogs upside down, but places hats less precisely; see
    /// `with_second_opinion`.
    turned: Option<PoseModel>,
}

fn load_dog_model(path: &Path) -> Result<PoseModel, Box<dyn Error>> {
    Ok(PoseModel::load(path, dog_keypoints::COUNT).map_err(|e| e.to_string())?)
}

impl HeadDetector for DogDetector {
    fn detect(&self, image: &RgbImage) -> Result<Vec<Head>, Box<dyn Error>> {
        let size = (image.width() as f32, image.height() as f32);
        let find = |model: &PoseModel, min_score: f32| {
            model
                .detect_augmented(image, min_score, &dog_keypoints::FLIP)
                .map_err(|e| e.to_string())
        };
        let first = find(&self.model, DOG_MIN_SCORE)?;
        let turned = match &self.turned {
            Some(turned) => find(turned, 0.0)?,
            None => Vec::new(),
        };
        // In order, so a duplicate loses to the hat before it.
        let mut found: Vec<(Head, [f32; 4])> = Vec::new();
        for (head, bbox) in with_second_opinion(&first, &turned, size) {
            let same_dog = found.iter().any(|(h, b)| {
                iou(b, &bbox) >= SAME_DOG_IOU
                    || distance((h.x, h.y), (head.x, head.y)) < SAME_HEAD * h.width.max(head.width)
            });
            if !same_dog {
                found.push((head, bbox));
            }
        }
        Ok(found.into_iter().map(|(head, _)| head).collect())
    }
}

/// Hats, each with its dog's box, in order of preference: for the first
/// model's dogs, best first, then for the turned model's dogs it is sure of.
///
/// The first model places hats more precisely, but it was never shown a dog
/// upside down: it reads one the right way up, taking an eye for the nose,
/// and puts the hat on the chin. Where the turned model's hat for the same dog
/// points the other way, the turned model's is used instead. Its hats for
/// dogs the first model gives none come last: mostly dogs lying on their
/// backs, which the first model misses.
fn with_second_opinion(
    first: &[Detection],
    turned: &[Detection],
    size: Point,
) -> Vec<(Head, [f32; 4])> {
    let mut hats = Vec::new();
    for d in first {
        let Some(head) = dog_head(&d.keypoints, d.score, size) else {
            continue;
        };
        let overlap = |t: &Detection| iou(&t.bbox, &d.bbox);
        let upside_down = turned
            .iter()
            .filter(|t| overlap(t) >= SAME_DOG_ACROSS_MODELS_IOU)
            .max_by(|a, b| overlap(a).total_cmp(&overlap(b)))
            .and_then(|t| Some((dog_head(&t.keypoints, t.score, size)?, t.bbox)))
            .filter(|(other, _)| tilt_between(&head, other) > MAX_TILT_DISAGREEMENT);
        hats.push(upside_down.unwrap_or((head, d.bbox)));
    }
    for t in turned.iter().filter(|t| t.score >= TURNED_MIN_SCORE) {
        if let Some(head) = dog_head(&t.keypoints, t.score, size) {
            hats.push((head, t.bbox));
        }
    }
    hats
}

/// How far apart two hats' tilts are, in radians, from 0 to pi.
fn tilt_between(a: &Head, b: &Head) -> f32 {
    let turn = a.roll - b.roll;
    turn.sin().atan2(turn.cos()).abs()
}

type Point = (f32, f32);

fn midpoint(a: Point, b: Point) -> Point {
    ((a.0 + b.0) / 2.0, (a.1 + b.1) / 2.0)
}

fn distance(a: Point, b: Point) -> f32 {
    (a.0 - b.0).hypot(a.1 - b.1)
}

/// The clockwise tilt of an "up" vector in image coordinates, where upright
/// is (0, -1): up = (sin roll, -cos roll) times its length.
fn roll_of(up: Point) -> f32 {
    up.0.atan2(-up.1)
}

fn visible(keypoints: &[Keypoint], i: usize) -> Option<Point> {
    keypoints
        .get(i)
        .filter(|k| k.visibility >= MIN_VISIBILITY && k.x.is_finite() && k.y.is_finite())
        .map(|k| (k.x, k.y))
}

/// A hat's placement before it becomes a `Head`.
struct Hat {
    x: f32,
    y: f32,
    width: f32,
    roll: f32,
}

/// Where a dog's hat goes, from its keypoints, in an image of `size`. `None`
/// unless an ear base and the nose or chin are visible.
fn dog_head(keypoints: &[Keypoint], score: f32, size: Point) -> Option<Head> {
    let (hat, facing) = fitted_hat(keypoints).or_else(|| flat_hat(keypoints))?;
    Some(Head {
        kind: Kind::Dog,
        flip: flops_left(&hat, facing, size),
        x: hat.x,
        y: hat.y,
        width: hat.width,
        roll: hat.roll,
        score,
    })
}

/// The hat from a 3D fit of the head (see `head_pose`), and which way the
/// face points as seen. Needs at least three of the ears, nose and chin,
/// including an ear and the nose or chin.
fn fitted_hat(keypoints: &[Keypoint]) -> Option<(Hat, Point)> {
    use dog_keypoints::*;
    let seen = |i: usize, model: Vec3| {
        visible(keypoints, i).map(|p| Observation {
            model,
            seen: p,
            weight: keypoints[i].visibility,
        })
    };
    let ears = [
        seen(LEFT_EAR_BASE, LEFT_EAR_AT),
        seen(RIGHT_EAR_BASE, RIGHT_EAR_AT),
    ];
    let face = [seen(NOSE, NOSE_AT), seen(CHIN, CHIN_AT)];
    let (ears_seen, face_seen) = (ears.iter().flatten().count(), face.iter().flatten().count());
    if ears_seen == 0 || face_seen == 0 || ears_seen + face_seen < 3 {
        return None;
    }
    let observations: Vec<Observation> = ears.iter().chain(&face).flatten().copied().collect();
    let mut pose = head_pose::fit(&observations, PITCH_PRIOR)?;
    if ears_seen == 2 {
        let swapped: Vec<Observation> = observations
            .iter()
            .map(|o| match o.model {
                m if m == LEFT_EAR_AT => Observation {
                    model: RIGHT_EAR_AT,
                    ..*o
                },
                m if m == RIGHT_EAR_AT => Observation {
                    model: LEFT_EAR_AT,
                    ..*o
                },
                _ => *o,
            })
            .collect();
        if let Some(other) = head_pose::fit(&swapped, PITCH_PRIOR)
            && other.cost + SWAPPED_EARS_PENALTY < pose.cost
        {
            pose = other;
        }
    }
    let up = pose.axis([0.0, 1.0, 0.0]);
    if up.0.hypot(up.1) < MIN_UP_SEEN {
        return None;
    }
    let (x, y) = pose.project(CROWN_AT);
    let hat = Hat {
        x,
        y,
        width: pose.scale * BRIM,
        roll: roll_of(up),
    };
    Some((hat, pose.axis([0.0, 0.0, 1.0])))
}

/// The hat from the ears and face as seen, without a 3D fit, and the
/// direction from the ears to the face. With only one ear base (a
/// three-quarter view, the far ear hidden) the dog is treated as in profile.
fn flat_hat(keypoints: &[Keypoint]) -> Option<(Hat, Point)> {
    use dog_keypoints::*;
    let (left_ear, right_ear) = match (
        visible(keypoints, LEFT_EAR_BASE),
        visible(keypoints, RIGHT_EAR_BASE),
    ) {
        (Some(left), Some(right)) => (left, right),
        (Some(ear), None) | (None, Some(ear)) => (ear, ear),
        (None, None) => return None,
    };
    let face = visible(keypoints, NOSE).or(visible(keypoints, CHIN))?;

    let crown = midpoint(left_ear, right_ear);
    let ear_span = distance(left_ear, right_ear);
    let face_length = distance(crown, face);
    if face_length < 1.0 {
        return None;
    }
    // Unit vector from the ears to the face, in image coordinates (y down).
    let towards_face = (
        (face.0 - crown.0) / face_length,
        (face.1 - crown.1) / face_length,
    );
    let (roll, anchor, width) = if ear_span >= MIN_EAR_SPAN_FOR_TILT * face_length {
        // Facing the camera, more or less: "up" is square to the line between
        // the ears, on the side away from the face.
        let across = (
            (right_ear.0 - left_ear.0) / ear_span,
            (right_ear.1 - left_ear.1) / ear_span,
        );
        let mut up = (across.1, -across.0);
        if up.0 * towards_face.0 + up.1 * towards_face.1 > 0.0 {
            up = (-up.0, -up.1);
        }
        (roll_of(up), crown, BRIM_PER_EAR_SPAN * ear_span)
    } else {
        // In profile: "up" is square to the snout, on the upper side.
        let mut up = (towards_face.1, -towards_face.0);
        if up.1 > 0.0 {
            up = (-up.0, -up.1);
        }
        let forward = (
            crown.0 + (face.0 - crown.0) * PROFILE_FORWARD,
            crown.1 + (face.1 - crown.1) * PROFILE_FORWARD,
        );
        let width = (BRIM_PER_EAR_SPAN * ear_span).max(BRIM_PER_FACE_LENGTH * face_length);
        (PROFILE_TILT * roll_of(up), forward, width)
    };
    // Lift the brim a little along the hat's own up.
    let (sin, cos) = roll.sin_cos();
    let hat = Hat {
        x: anchor.0 + sin * BRIM_LIFT * width,
        y: anchor.1 - cos * BRIM_LIFT * width,
        width,
        roll,
    };
    Some((hat, towards_face))
}

/// Whether the hat should be mirrored so its tip flops left. The tip trails
/// behind a face turned to the side; for a face towards the camera it goes
/// wherever more of it stays in the picture (right if it makes no
/// difference).
fn flops_left(hat: &Hat, facing: Point, size: Point) -> bool {
    let (sin, cos) = hat.roll.sin_cos();
    let sideways = facing.0 * cos + facing.1 * sin;
    if sideways.abs() >= MIN_SIDEWAYS {
        return sideways > 0.0;
    }
    let overflow = |side: f32| {
        let (u, v) = (side * TIP.0, TIP.1);
        let x = hat.x + hat.width * (u * cos + v * sin);
        let y = hat.y + hat.width * (u * sin - v * cos);
        (-x).max(0.0) + (x - size.0).max(0.0) + (-y).max(0.0) + (y - size.1).max(0.0)
    };
    overflow(1.0) > overflow(-1.0) + 1.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use dog_keypoints::*;

    const SIZE: Point = (600.0, 448.0);

    /// A dog's keypoints with only the given ones visible.
    fn keypoints(visible: &[(usize, Point)]) -> Vec<Keypoint> {
        let mut all = vec![
            Keypoint {
                x: 0.0,
                y: 0.0,
                visibility: 0.0
            };
            COUNT
        ];
        for &(i, (x, y)) in visible {
            all[i] = Keypoint {
                x,
                y,
                visibility: 0.9,
            };
        }
        all
    }

    /// The template's ears, nose and chin as seen with the head turned by
    /// `yaw` degrees (positive: the dog looks to the image's left), then
    /// tilted clockwise by `roll` degrees, 80 pixels between the ear bases,
    /// ears centred on (300, 200).
    fn seen(yaw: f32, roll: f32) -> Vec<Keypoint> {
        let (sy, cy) = yaw.to_radians().sin_cos();
        let (sr, cr) = roll.to_radians().sin_cos();
        let at = |p: Vec3| {
            // Facing the camera, then turned about the vertical...
            let (x, y) = (cy * p[0] - sy * p[2], -p[1]);
            // ...then tilted in the picture.
            (
                300.0 + 80.0 * (cr * x - sr * y),
                200.0 + 80.0 * (sr * x + cr * y),
            )
        };
        keypoints(&[
            (LEFT_EAR_BASE, at(LEFT_EAR_AT)),
            (RIGHT_EAR_BASE, at(RIGHT_EAR_AT)),
            (NOSE, at(NOSE_AT)),
            (CHIN, at(CHIN_AT)),
        ])
    }

    #[test]
    fn dog_facing_the_camera_gets_a_level_hat_on_its_head() {
        let head = dog_head(&seen(0.0, 0.0), 0.8, SIZE).unwrap();
        assert_eq!(head.kind, Kind::Dog);
        assert!(head.roll.abs() < 0.02, "roll {}", head.roll);
        assert!((head.x - 300.0).abs() < 1.0);
        assert!((head.y - 204.0).abs() < 1.0, "brim just below the ear line");
        assert!((head.width - 80.0 * BRIM).abs() < 2.0);
        assert!(!head.flip, "plenty of room: the tip flops right");
        assert_eq!(head.score, 0.8);
    }

    #[test]
    fn tilted_head_tilts_the_hat() {
        let head = dog_head(&seen(0.0, 25.0), 0.8, SIZE).unwrap();
        assert!(
            (head.roll.to_degrees() - 25.0).abs() < 1.0,
            "roll {}",
            head.roll
        );
        let upside_down = dog_head(&seen(0.0, 180.0), 0.8, SIZE).unwrap();
        assert!((upside_down.roll.abs().to_degrees() - 180.0).abs() < 1.0);
        assert!((upside_down.x - 300.0).abs() < 1.0);
        assert!((upside_down.y - 196.0).abs() < 1.0, "on the ear line");
    }

    #[test]
    fn turned_head_keeps_its_hat_size_and_the_tip_trails() {
        for yaw in [-60.0, 60.0] {
            let head = dog_head(&seen(yaw, 0.0), 0.8, SIZE).unwrap();
            assert!(
                (head.width / (80.0 * BRIM) - 1.0).abs() < 0.05,
                "width {} at yaw {yaw}",
                head.width
            );
            assert!(head.roll.abs() < 0.05, "roll {} at yaw {yaw}", head.roll);
            // Looking left (positive yaw), the tip flops right: not flipped.
            assert_eq!(head.flip, yaw < 0.0, "yaw {yaw}");
        }
    }

    #[test]
    fn swapped_ears_still_give_an_upright_hat() {
        let mut swapped = seen(0.0, 0.0);
        swapped.swap(LEFT_EAR_BASE, RIGHT_EAR_BASE);
        let head = dog_head(&swapped, 0.8, SIZE).unwrap();
        assert!(head.roll.abs() < 0.05, "roll {}", head.roll);
        assert!((head.width - 80.0 * BRIM).abs() < 4.0);
    }

    #[test]
    fn hat_near_the_right_edge_flops_left() {
        let mut near_edge = seen(0.0, 0.0);
        for k in near_edge.iter_mut() {
            k.x += 260.0;
        }
        assert!(dog_head(&near_edge, 0.8, SIZE).unwrap().flip);
    }

    #[test]
    fn two_keypoints_fall_back_to_the_flat_rule() {
        // One ear and the nose, too few for a fit: treated as a profile.
        let profile = keypoints(&[(LEFT_EAR_BASE, (140.0, 100.0)), (NOSE, (100.0, 160.0))]);
        assert!(fitted_hat(&profile).is_none());
        let head = dog_head(&profile, 0.8, SIZE).unwrap();
        // Sized by the face, from the ear (140, 100) to the nose (100, 160),
        // and moved towards it; the tip trails behind, to the right.
        let face_length = (40.0f32).hypot(60.0);
        assert!((head.width - BRIM_PER_FACE_LENGTH * face_length).abs() < 1e-3);
        assert!(head.x < 140.0);
        assert!(!head.flip);
    }

    #[test]
    fn flat_rule_levels_the_hat_between_the_ears() {
        let (hat, _) = flat_hat(&keypoints(&[
            (LEFT_EAR_BASE, (140.0, 120.0)),
            (RIGHT_EAR_BASE, (60.0, 80.0)),
            (NOSE, (80.0, 160.0)),
        ]))
        .unwrap();
        // The dog's left ear (image right) lower: head tilted clockwise.
        assert!(
            (hat.roll - (40.0f32).atan2(80.0)).abs() < 1e-3,
            "roll {}",
            hat.roll
        );
        assert!((hat.width - BRIM_PER_EAR_SPAN * 80.0f32.hypot(40.0)).abs() < 1e-3);
    }

    #[test]
    fn no_hat_without_an_ear_and_a_face() {
        let mut no_ears = seen(0.0, 0.0);
        no_ears[LEFT_EAR_BASE].visibility = 0.1;
        no_ears[RIGHT_EAR_BASE].visibility = 0.1;
        assert!(dog_head(&no_ears, 0.8, SIZE).is_none());
        let mut no_face = seen(0.0, 0.0);
        no_face[NOSE].visibility = 0.1;
        no_face[CHIN].visibility = 0.1;
        assert!(dog_head(&no_face, 0.8, SIZE).is_none());
        assert!(dog_head(&[], 0.8, SIZE).is_none());
    }

    #[test]
    fn the_turned_model_decides_which_way_up_a_dog_is() {
        let dog = |keypoints: Vec<Keypoint>, score: f32| Detection {
            score,
            bbox: [200.0, 100.0, 400.0, 400.0],
            keypoints,
        };
        // Read the right way up by the first model and upside down by the
        // turned one: the turned model's hat. Its own hat for the dog
        // follows, to be dropped as a duplicate.
        let hats = with_second_opinion(
            &[dog(seen(0.0, 0.0), 0.8)],
            &[dog(seen(0.0, 180.0), 0.5)],
            SIZE,
        );
        assert_eq!(hats.len(), 2);
        assert!((hats[0].0.roll.abs().to_degrees() - 180.0).abs() < 1.0);
        // Tilted differently, but the same way up: the first model's hat. The
        // turned model is too unsure of the dog for a hat of its own.
        let hats = with_second_opinion(
            &[dog(seen(0.0, 0.0), 0.8)],
            &[dog(seen(0.0, 40.0), 0.2)],
            SIZE,
        );
        assert_eq!(hats.len(), 1);
        assert!(hats[0].0.roll.abs() < 0.02);
        // A dog only the turned model finds.
        assert_eq!(
            with_second_opinion(&[], &[dog(seen(0.0, 180.0), 0.5)], SIZE).len(),
            1
        );
    }

    #[test]
    fn heads_serialise_for_the_frame_backend() {
        let head = dog_head(&seen(0.0, 0.0), 0.8, SIZE).unwrap();
        let json = serde_json::to_value([&head]).unwrap();
        assert_eq!(json[0]["kind"], "dog");
        for field in ["x", "y", "width", "roll", "score"] {
            assert!(json[0][field].is_number(), "{field}");
        }
        assert_eq!(json[0]["flip"], false);
    }
}
