//! Runs an Ultralytics YOLO pose model on a photo.
//!
//! The model is an ONNX export with a fixed 640x640 input and no built-in NMS
//! (`yolo export format=onnx imgsz=640 simplify=True`). Its one output is
//! `[1, 5 + 3K, N]`: for each of N candidates a box (centre x, centre y, width,
//! height), a score, and K keypoints as (x, y, visibility). Scores and
//! visibilities are already probabilities, and coordinates are in input pixels.
//! Nothing here knows what the keypoints mean; see `heads` for that.
//!
//! `detect_augmented` runs the model three times, on the photo, its mirror
//! image and a zoomed-out copy, and averages what the runs agree on: fewer
//! missed animals and steadier keypoints, for three times the work.

use image::{Rgb, RgbImage, imageops};
use std::path::Path;
use tract_onnx::prelude::*;

const INPUT_SIZE: u32 = 640;
/// Ultralytics pads letterboxed images with this grey.
const PAD_GREY: u8 = 114;
/// Overlapping candidates above this IoU are one object.
const NMS_IOU: f32 = 0.45;
/// More objects than this in a family photo means something is wrong.
const MAX_DETECTIONS: usize = 20;
/// Each augmented run keeps candidates down to this score, so that an object
/// one run is unsure of still counts when another run is surer.
const PASS_MIN_SCORE: f32 = 0.1;
/// How much of the model input the photo fills in the zoomed-out run. Close-ups
/// of a face, which the model often misses, then look more like the whole
/// animals it learned from.
const ZOOMED_OUT_FILL: f32 = 1.0 / 1.6;
/// Detections from different runs overlapping this much are the same object.
const SAME_OBJECT_IOU: f32 = 0.5;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Keypoint {
    pub x: f32,
    pub y: f32,
    pub visibility: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub score: f32,
    /// Left, top, right, bottom, in pixels of the image passed to `detect`.
    pub bbox: [f32; 4],
    pub keypoints: Vec<Keypoint>,
}

pub struct PoseModel {
    plan: std::sync::Arc<TypedSimplePlan>,
    keypoints: usize,
}

impl PoseModel {
    /// Load a model and check that it has `keypoints` keypoints per object.
    pub fn load(path: &Path, keypoints: usize) -> TractResult<PoseModel> {
        let size = INPUT_SIZE as usize;
        let model = tract_onnx::onnx()
            .model_for_path(path)?
            .with_input_fact(0, f32::fact([1, 3, size, size]).into())?
            .into_optimized()?;
        let shape = model
            .output_fact(0)?
            .shape
            .as_concrete()
            .map(<[usize]>::to_vec);
        let expected_channels = 5 + 3 * keypoints;
        match shape.as_deref() {
            Some([1, channels, _]) if *channels == expected_channels => {}
            other => {
                return Err(TractError::msg(format!(
                    "expected a pose model with {keypoints} keypoints, output [1, {expected_channels}, N]; got {other:?}"
                )));
            }
        }
        Ok(PoseModel {
            plan: model.into_runnable()?,
            keypoints,
        })
    }

    /// Objects scoring at least `min_score`, best first, with overlapping
    /// candidates merged.
    pub fn detect(&self, image: &RgbImage, min_score: f32) -> TractResult<Vec<Detection>> {
        self.run(image, 1.0, min_score)
    }

    /// Like `detect`, but from three runs: on the photo, on its mirror image
    /// and on the photo shrunk within the model input. Detections of the same
    /// object are merged: the best run's score, the runs' average visibility
    /// for each keypoint, and positions averaged by visibility. `flip_index`
    /// gives each keypoint's left/right counterpart, for the mirrored run.
    pub fn detect_augmented(
        &self,
        image: &RgbImage,
        min_score: f32,
        flip_index: &[usize],
    ) -> TractResult<Vec<Detection>> {
        if flip_index.len() != self.keypoints || flip_index.iter().any(|&i| i >= self.keypoints) {
            return Err(TractError::msg("flip index does not match the keypoints"));
        }
        let width = image.width() as f32;
        let plain = self.detect(image, PASS_MIN_SCORE)?;
        let mirrored = self
            .detect(&imageops::flip_horizontal(image), PASS_MIN_SCORE)?
            .into_iter()
            .map(|d| unmirror(d, width, flip_index))
            .collect();
        let zoomed_out = self.run(image, ZOOMED_OUT_FILL, PASS_MIN_SCORE)?;
        let mut merged = merge_runs(&[plain, mirrored, zoomed_out]);
        merged.retain(|d| d.score >= min_score);
        merged.sort_by(|a, b| b.score.total_cmp(&a.score));
        Ok(merged)
    }

    /// One run, with the photo filling `fill` of the model input: objects
    /// scoring at least `min_score`, overlapping candidates merged.
    fn run(&self, image: &RgbImage, fill: f32, min_score: f32) -> TractResult<Vec<Detection>> {
        let (input, letterbox) = letterbox(image, fill);
        let outputs = self.plan.run(tvec!(input.into()))?;
        let output = outputs[0].to_plain_array_view::<f32>()?;
        let output = output.into_dimensionality::<tract_ndarray::Ix3>()?;
        let mut candidates = Vec::new();
        for n in 0..output.shape()[2] {
            let score = output[[0, 4, n]];
            if score.is_nan() || score < min_score {
                continue;
            }
            let (cx, cy) = (output[[0, 0, n]], output[[0, 1, n]]);
            let (half_w, half_h) = (output[[0, 2, n]] / 2.0, output[[0, 3, n]] / 2.0);
            let (left, top) = letterbox.to_image(cx - half_w, cy - half_h);
            let (right, bottom) = letterbox.to_image(cx + half_w, cy + half_h);
            let keypoints = (0..self.keypoints)
                .map(|k| {
                    let (x, y) =
                        letterbox.to_image(output[[0, 5 + 3 * k, n]], output[[0, 6 + 3 * k, n]]);
                    Keypoint {
                        x,
                        y,
                        visibility: output[[0, 7 + 3 * k, n]],
                    }
                })
                .collect();
            candidates.push(Detection {
                score,
                bbox: [left, top, right, bottom],
                keypoints,
            });
        }
        Ok(non_max_suppression(candidates))
    }
}

/// How the photo was placed in the square model input.
struct Letterbox {
    /// Per axis, because the scaled size is rounded to whole pixels.
    scale_x: f32,
    scale_y: f32,
    pad_x: f32,
    pad_y: f32,
}

impl Letterbox {
    fn to_image(&self, x: f32, y: f32) -> (f32, f32) {
        (
            (x - self.pad_x) / self.scale_x,
            (y - self.pad_y) / self.scale_y,
        )
    }
}

/// Scale the photo to fit `fill` of the model input without distortion,
/// centre it on grey, and lay it out as a normalised `[1, 3, H, W]` tensor.
fn letterbox(image: &RgbImage, fill: f32) -> (Tensor, Letterbox) {
    let size = INPUT_SIZE;
    let scale =
        fill * (size as f32 / image.width() as f32).min(size as f32 / image.height() as f32);
    let width = ((image.width() as f32 * scale).round() as u32).clamp(1, size);
    let height = ((image.height() as f32 * scale).round() as u32).clamp(1, size);
    let resized = imageops::resize(image, width, height, imageops::FilterType::Triangle);
    let mut canvas = RgbImage::from_pixel(size, size, Rgb([PAD_GREY; 3]));
    let (pad_x, pad_y) = ((size - width) / 2, (size - height) / 2);
    imageops::replace(&mut canvas, &resized, pad_x.into(), pad_y.into());
    let side = size as usize;
    let tensor = tract_ndarray::Array4::from_shape_fn((1, 3, side, side), |(_, c, y, x)| {
        canvas.get_pixel(x as u32, y as u32)[c] as f32 / 255.0
    });
    (
        tensor.into(),
        Letterbox {
            scale_x: width as f32 / image.width() as f32,
            scale_y: height as f32 / image.height() as f32,
            pad_x: pad_x as f32,
            pad_y: pad_y as f32,
        },
    )
}

/// A detection from the mirrored image, put back into the photo's coordinates.
fn unmirror(mut d: Detection, width: f32, flip_index: &[usize]) -> Detection {
    d.bbox = [width - d.bbox[2], d.bbox[1], width - d.bbox[0], d.bbox[3]];
    // In the mirror the animal's left looks like its right.
    let keypoints: Vec<Keypoint> = flip_index.iter().map(|&i| d.keypoints[i]).collect();
    d.keypoints = keypoints
        .into_iter()
        .map(|k| Keypoint {
            x: width - k.x,
            ..k
        })
        .collect();
    d
}

/// Group the runs' detections by object and average each group.
fn merge_runs(runs: &[Vec<Detection>]) -> Vec<Detection> {
    let mut groups: Vec<Vec<&Detection>> = Vec::new();
    for run in runs {
        let mut run: Vec<&Detection> = run.iter().collect();
        run.sort_by(|a, b| b.score.total_cmp(&a.score));
        let already = groups.len();
        let mut taken = vec![false; already];
        for d in run {
            let best = (0..already)
                .filter(|&g| !taken[g])
                .map(|g| (g, iou(&groups[g][0].bbox, &d.bbox)))
                .filter(|&(_, overlap)| overlap >= SAME_OBJECT_IOU)
                .max_by(|a, b| a.1.total_cmp(&b.1));
            match best {
                Some((g, _)) => {
                    taken[g] = true;
                    groups[g].push(d);
                }
                None => groups.push(vec![d]),
            }
        }
    }
    groups.into_iter().map(|g| average(&g)).collect()
}

fn average(group: &[&Detection]) -> Detection {
    let n = group.len() as f32;
    let mut bbox = [0.0; 4];
    for (i, side) in bbox.iter_mut().enumerate() {
        *side = group.iter().map(|d| d.bbox[i]).sum::<f32>() / n;
    }
    let keypoints = (0..group[0].keypoints.len())
        .map(|k| {
            let points = group.iter().map(|d| d.keypoints[k]);
            // Weight positions by visibility: a run that saw the point knows
            // better where it is.
            let weight = |p: Keypoint| p.visibility.max(1e-3);
            let total: f32 = points.clone().map(weight).sum();
            Keypoint {
                x: points.clone().map(|p| p.x * weight(p)).sum::<f32>() / total,
                y: points.clone().map(|p| p.y * weight(p)).sum::<f32>() / total,
                visibility: points.map(|p| p.visibility).sum::<f32>() / n,
            }
        })
        .collect();
    Detection {
        score: group.iter().map(|d| d.score).fold(0.0, f32::max),
        bbox,
        keypoints,
    }
}

/// Intersection over union of two boxes (left, top, right, bottom).
pub fn iou(a: &[f32; 4], b: &[f32; 4]) -> f32 {
    let area = |r: &[f32; 4]| (r[2] - r[0]).max(0.0) * (r[3] - r[1]).max(0.0);
    let overlap = [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ];
    let intersection = area(&overlap);
    let union = area(a) + area(b) - intersection;
    if union > 0.0 {
        intersection / union
    } else {
        0.0
    }
}

fn non_max_suppression(mut candidates: Vec<Detection>) -> Vec<Detection> {
    candidates.sort_by(|a, b| b.score.total_cmp(&a.score));
    let mut kept: Vec<Detection> = Vec::new();
    for candidate in candidates {
        if kept.len() == MAX_DETECTIONS {
            break;
        }
        if kept.iter().all(|k| iou(&k.bbox, &candidate.bbox) < NMS_IOU) {
            kept.push(candidate);
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(score: f32, bbox: [f32; 4]) -> Detection {
        Detection {
            score,
            bbox,
            keypoints: Vec::new(),
        }
    }

    #[test]
    fn iou_of_boxes() {
        let a = [0.0, 0.0, 10.0, 10.0];
        assert_eq!(iou(&a, &a), 1.0);
        assert_eq!(iou(&a, &[20.0, 20.0, 30.0, 30.0]), 0.0);
        assert!((iou(&a, &[5.0, 0.0, 15.0, 10.0]) - 1.0 / 3.0).abs() < 1e-6);
        assert_eq!(iou(&[0.0; 4], &[0.0; 4]), 0.0);
    }

    #[test]
    fn nms_keeps_the_best_of_each_object() {
        let kept = non_max_suppression(vec![
            detection(0.6, [0.0, 0.0, 10.0, 10.0]),
            detection(0.9, [1.0, 1.0, 11.0, 11.0]),
            detection(0.8, [50.0, 50.0, 60.0, 60.0]),
        ]);
        let scores: Vec<f32> = kept.iter().map(|d| d.score).collect();
        assert_eq!(scores, [0.9, 0.8]);
    }

    #[test]
    fn letterbox_round_trips_coordinates() {
        // A landscape display image: scaled to 640 wide, padded top and bottom.
        let (tensor, letterbox) = letterbox(&RgbImage::new(600, 448), 1.0);
        assert_eq!(tensor.shape(), [1, 3, 640, 640]);
        assert_eq!(letterbox.pad_x, 0.0);
        let (x, y) = letterbox.to_image(320.0, 320.0);
        assert!((x - 300.0).abs() < 0.5 && (y - 224.0).abs() < 0.5);
        // A portrait one: padded left and right.
        let (_, letterbox) = super::letterbox(&RgbImage::new(300, 448), 1.0);
        assert!(letterbox.pad_x > 0.0 && letterbox.pad_y == 0.0);
        let (x, y) = letterbox.to_image(320.0, 0.0);
        assert!((x - 150.0).abs() < 0.5 && y.abs() < 0.5);
        // Zoomed out: 400 pixels wide in the middle of the input.
        let (_, letterbox) = super::letterbox(&RgbImage::new(600, 448), 0.625);
        assert_eq!(letterbox.pad_x, 120.0);
        let (x, y) = letterbox.to_image(120.0, 320.0);
        assert!(x.abs() < 0.5 && (y - 224.0).abs() < 1.0);
    }

    fn keypoint(x: f32, y: f32, visibility: f32) -> Keypoint {
        Keypoint { x, y, visibility }
    }

    #[test]
    fn mirrored_detections_are_put_back() {
        // Two keypoints that are each other's counterparts, and one that is not.
        let mirrored = Detection {
            score: 0.8,
            bbox: [10.0, 20.0, 110.0, 120.0],
            keypoints: vec![
                keypoint(20.0, 30.0, 0.9),
                keypoint(40.0, 50.0, 0.8),
                keypoint(60.0, 70.0, 0.7),
            ],
        };
        let d = unmirror(mirrored, 600.0, &[1, 0, 2]);
        assert_eq!(d.bbox, [490.0, 20.0, 590.0, 120.0]);
        assert_eq!(d.keypoints[0], keypoint(560.0, 50.0, 0.8));
        assert_eq!(d.keypoints[1], keypoint(580.0, 30.0, 0.9));
        assert_eq!(d.keypoints[2], keypoint(540.0, 70.0, 0.7));
    }

    #[test]
    fn runs_are_merged_by_object() {
        let dog = |score, x, visibility| Detection {
            score,
            bbox: [x, 0.0, x + 100.0, 100.0],
            keypoints: vec![keypoint(x, 10.0, visibility)],
        };
        let merged = merge_runs(&[
            vec![dog(0.3, 0.0, 0.9), dog(0.7, 300.0, 0.8)],
            vec![dog(0.6, 4.0, 0.3)],
        ]);
        assert_eq!(merged.len(), 2);
        let both = merged.iter().find(|d| d.bbox[0] < 100.0).unwrap();
        assert_eq!(both.score, 0.6, "the surer run's score");
        assert_eq!(both.bbox[0], 2.0);
        // Position weighted by visibility, visibility averaged.
        assert!((both.keypoints[0].x - 1.0).abs() < 1e-4);
        assert!((both.keypoints[0].visibility - 0.6).abs() < 1e-6);
        // The dog only one run found is kept as it was.
        let one = merged.iter().find(|d| d.bbox[0] >= 100.0).unwrap();
        assert_eq!(one.score, 0.7);
        assert_eq!(one.keypoints[0].visibility, 0.8);
    }
}
