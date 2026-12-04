//! Which way a head is turned, from a few keypoints.
//!
//! A head is treated as a rigid 3D shape, a template of a few points such as
//! the ears and nose, seen under weak perspective: rotated, scaled and shifted,
//! with depth simply dropped. Fitting the template to where the keypoints are
//! seen gives the head's yaw, pitch and roll and its size in pixels, which say
//! where the top of the head is and how big a hat it needs even when the head
//! is turned away from the camera.
//!
//! Template coordinates: x towards the subject's left, y up through the top of
//! the head, z forward (out of the face). Image coordinates: x right, y down.
//! Yaw turns the head left or right, pitch nods it, roll tilts it in the
//! picture; all zero is upright and facing the camera.

pub type Vec3 = [f32; 3];

/// A template point and where it is seen.
#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub model: Vec3,
    pub seen: (f32, f32),
    /// How much to trust it, e.g. the keypoint's visibility.
    pub weight: f32,
}

#[derive(Debug, Clone, Copy)]
pub struct Pose {
    pub yaw: f32,
    pub pitch: f32,
    /// Pixels per template unit.
    pub scale: f32,
    /// First two rows of the rotation: template axes as seen.
    rows: [Vec3; 2],
    shift: (f32, f32),
    /// What the fit minimises: the fraction of the keypoints' spread the
    /// pose does not explain (0 is a perfect fit), plus the pitch prior.
    pub cost: f32,
}

/// Search range and steps, in degrees. Beyond ±100° of yaw the face is turned
/// away and its keypoints are not visible anyway.
const YAW_LIMIT: i32 = 100;
const PITCH_LIMIT: i32 = 75;
const COARSE_STEP: i32 = 5;

impl Pose {
    /// Where a template point is seen.
    pub fn project(&self, p: Vec3) -> (f32, f32) {
        (
            self.scale * dot(self.rows[0], p) + self.shift.0,
            self.scale * dot(self.rows[1], p) + self.shift.1,
        )
    }

    /// A template direction as seen, with length 1 when it is square to the
    /// camera and shorter as it turns towards or away from it.
    pub fn axis(&self, direction: Vec3) -> (f32, f32) {
        (dot(self.rows[0], direction), dot(self.rows[1], direction))
    }
}

fn dot(a: Vec3, b: Vec3) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

/// The rotation for a pose, as a matrix acting on template points.
fn rotation(yaw: f32, pitch: f32, roll: f32) -> [Vec3; 3] {
    let (sy, cy) = yaw.sin_cos();
    let (sp, cp) = pitch.sin_cos();
    let (sr, cr) = roll.sin_cos();
    // Facing the camera: template y is image up, template z points at the
    // camera; then yaw (about the vertical), pitch (about the horizontal) and
    // roll (about the line of sight).
    let facing = [[1.0, 0.0, 0.0], [0.0, -1.0, 0.0], [0.0, 0.0, -1.0]];
    let yaw = [[cy, 0.0, sy], [0.0, 1.0, 0.0], [-sy, 0.0, cy]];
    let pitch = [[1.0, 0.0, 0.0], [0.0, cp, -sp], [0.0, sp, cp]];
    let roll = [[cr, -sr, 0.0], [sr, cr, 0.0], [0.0, 0.0, 1.0]];
    multiply(roll, multiply(pitch, multiply(yaw, facing)))
}

fn multiply(a: [Vec3; 3], b: [Vec3; 3]) -> [Vec3; 3] {
    let mut c = [[0.0; 3]; 3];
    for (i, row) in c.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = (0..3).map(|k| a[i][k] * b[k][j]).sum();
        }
    }
    c
}

/// The pose that best explains the observations. Yaw and pitch are searched
/// on a grid, then refined; for each, roll, scale and shift follow in closed
/// form. `pitch_prior` (per radian squared) settles ties between poses that
/// fit equally well, which three keypoints often allow, in favour of a level
/// head. `None` if the observations are all in one place.
pub fn fit(observations: &[Observation], pitch_prior: f32) -> Option<Pose> {
    let better = |best: Option<Pose>, candidate: Option<Pose>| match (best, candidate) {
        (Some(b), Some(c)) if c.cost < b.cost => Some(c),
        (None, c) => c,
        (b, _) => b,
    };
    let radians = |degrees: f32| degrees.to_radians();
    let mut best = None;
    for yaw in (-YAW_LIMIT..=YAW_LIMIT).step_by(COARSE_STEP as usize) {
        for pitch in (-PITCH_LIMIT..=PITCH_LIMIT).step_by(COARSE_STEP as usize) {
            let pose = fit_roll(
                observations,
                radians(yaw as f32),
                radians(pitch as f32),
                pitch_prior,
            );
            best = better(best, pose);
        }
    }
    let coarse = best?;
    for d_yaw in 1 - COARSE_STEP..COARSE_STEP {
        for d_pitch in 1 - COARSE_STEP..COARSE_STEP {
            let pose = fit_roll(
                observations,
                coarse.yaw + radians(d_yaw as f32),
                coarse.pitch + radians(d_pitch as f32),
                pitch_prior,
            );
            best = better(best, pose);
        }
    }
    best
}

/// For a given yaw and pitch, the in-picture rotation, scale and shift that
/// best match the observations (a weighted 2D similarity fit).
fn fit_roll(observations: &[Observation], yaw: f32, pitch: f32, pitch_prior: f32) -> Option<Pose> {
    let total: f32 = observations.iter().map(|o| o.weight).sum();
    if total <= 0.0 {
        return None;
    }
    let unrolled = rotation(yaw, pitch, 0.0);
    let project = |o: &Observation| (dot(unrolled[0], o.model), dot(unrolled[1], o.model));
    let weighted_mean = |point: &dyn Fn(&Observation) -> (f32, f32)| {
        observations.iter().fold((0.0, 0.0), |sum, o| {
            let p = point(o);
            (
                sum.0 + o.weight * p.0 / total,
                sum.1 + o.weight * p.1 / total,
            )
        })
    };
    let q_mean = weighted_mean(&project);
    let u_mean = weighted_mean(&|o| o.seen);
    // a and b: how much the template, as projected, lines up with what is
    // seen, and how much it would after a quarter turn.
    let (mut a, mut b, mut qq, mut uu) = (0.0, 0.0, 0.0, 0.0);
    for o in observations {
        let q = project(o);
        let (qx, qy) = (q.0 - q_mean.0, q.1 - q_mean.1);
        let (ux, uy) = (o.seen.0 - u_mean.0, o.seen.1 - u_mean.1);
        a += o.weight * (qx * ux + qy * uy);
        b += o.weight * (qx * uy - qy * ux);
        qq += o.weight * (qx * qx + qy * qy);
        uu += o.weight * (ux * ux + uy * uy);
    }
    if qq < 1e-6 || uu < 1e-6 {
        return None;
    }
    let roll = b.atan2(a);
    let scale = a.hypot(b) / qq;
    let error = ((uu - (a * a + b * b) / qq) / uu).max(0.0);
    let full = rotation(yaw, pitch, roll);
    let (sin, cos) = roll.sin_cos();
    let turned_mean = (
        cos * q_mean.0 - sin * q_mean.1,
        sin * q_mean.0 + cos * q_mean.1,
    );
    Some(Pose {
        yaw,
        pitch,
        scale,
        rows: [full[0], full[1]],
        shift: (
            u_mean.0 - scale * turned_mean.0,
            u_mean.1 - scale * turned_mean.1,
        ),
        cost: error + pitch_prior * pitch * pitch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE: [Vec3; 4] = [
        [0.5, 0.0, 0.0],
        [-0.5, 0.0, 0.0],
        [0.0, -0.76, 1.45],
        [0.0, -1.12, 0.93],
    ];

    /// The template as seen in a known pose.
    fn seen(yaw: f32, pitch: f32, roll: f32, scale: f32, shift: (f32, f32)) -> Vec<Observation> {
        let r = rotation(yaw.to_radians(), pitch.to_radians(), roll.to_radians());
        TEMPLATE
            .iter()
            .map(|&p| Observation {
                model: p,
                seen: (
                    scale * dot(r[0], p) + shift.0,
                    scale * dot(r[1], p) + shift.1,
                ),
                weight: 1.0,
            })
            .collect()
    }

    #[test]
    fn recovers_a_known_pose() {
        for (yaw, pitch, roll) in [(0.0, 0.0, 0.0), (30.0, -10.0, 20.0), (-60.0, 15.0, -100.0)] {
            let pose = fit(&seen(yaw, pitch, roll, 50.0, (300.0, 200.0)), 0.0).unwrap();
            assert!((pose.yaw.to_degrees() - yaw).abs() < 1.5, "yaw {pose:?}");
            assert!(
                (pose.pitch.to_degrees() - pitch).abs() < 1.5,
                "pitch {pose:?}"
            );
            let up = pose.axis([0.0, 1.0, 0.0]);
            let seen_roll = up.0.atan2(-up.1).to_degrees();
            assert!((seen_roll - roll).abs() < 1.5, "roll {seen_roll} {pose:?}");
            assert!((pose.scale / 50.0 - 1.0).abs() < 0.03, "scale {pose:?}");
            assert!(pose.cost < 1e-3, "exact fit");
            // The template's origin lands where it was put.
            let (x, y) = pose.project([0.0; 3]);
            assert!((x - 300.0).abs() < 2.0 && (y - 200.0).abs() < 2.0);
        }
    }

    #[test]
    fn upright_face_has_its_up_axis_pointing_up() {
        let pose = fit(&seen(0.0, 0.0, 0.0, 50.0, (0.0, 0.0)), 0.0).unwrap();
        let (x, y) = pose.axis([0.0, 1.0, 0.0]);
        assert!(x.abs() < 0.03 && (y + 1.0).abs() < 0.03, "({x}, {y})");
    }

    #[test]
    fn nothing_to_fit() {
        let one_place = [Observation {
            model: TEMPLATE[0],
            seen: (1.0, 1.0),
            weight: 1.0,
        }; 3];
        assert!(fit(&one_place, 0.0).is_none());
        assert!(fit(&[], 0.0).is_none());
    }
}
