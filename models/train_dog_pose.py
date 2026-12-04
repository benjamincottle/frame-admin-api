"""Train the dog head model used for the December hats (see src/heads.rs).

Fine-tunes Ultralytics' YOLO26n pose model on their dog-pose dataset (24
keypoints, about 340 MB, downloaded automatically) and exports it to ONNX in
the form src/yolo_pose.rs expects: fixed 640x640 input, no NMS in the graph.

Run it somewhere with a GPU (a free Colab GPU works; CPU takes days):

    pip install ultralytics onnx onnxslim
    python train_dog_pose.py --project /content/drive/MyDrive/dog-pose

then copy the printed .onnx file to models/dog-pose.onnx.

Nearly every dog in dog-pose is upright, so a model trained on it alone
misreads dogs lying on their backs: it takes an eye for the nose. A second
run makes a model that knows them:

    python train_dog_pose.py --rotate --project /content/drive/MyDrive/dog-pose

It carries on from the first run's best weights, training on dog-pose plus
copies of half its photos turned by 90, 180 or 270 degrees, and on small random
tilts. Quarter turns keep the labels exact: boxes stay upright and a dog's left
ear stays its left ear. (Ultralytics' upside-down flip would not: it mirrors
the dog without swapping its left and right labels.) Copy its .onnx file to
models/dog-pose-turned.onnx: the service uses it alongside the first model
(see models/README.md).

With --project on Google Drive (mount it first:
`from google.colab import drive; drive.mount('/content/drive')`), a session
that disconnects loses nothing: run the same command again and training
resumes from the last finished epoch.

Licences: Ultralytics code and the weights it produces are AGPL-3.0; the
dog-pose images are for research and personal use (Stanford Dogs).
"""

import argparse
import os
import random
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cv2
import numpy as np
from ultralytics import YOLO, settings
from ultralytics.data.utils import check_det_dataset
from ultralytics.utils import YAML

# Share of the photos that also get a turned copy in the --rotate run.
TURNED_SHARE = 0.5
# Random tilt either way, in degrees, in the --rotate run.
TILT = 15
# Clockwise turns.
TURNS = {
    90: cv2.ROTATE_90_CLOCKWISE,
    180: cv2.ROTATE_180,
    270: cv2.ROTATE_90_COUNTERCLOCKWISE,
}
IMAGE_SUFFIXES = {".jpg", ".jpeg", ".png", ".bmp", ".webp"}


def turn_point(x, y, degrees):
    """Where a point, as a fraction of the image's width and height, ends up
    when the image is turned clockwise."""
    if degrees == 90:
        return 1 - y, x
    if degrees == 180:
        return 1 - x, 1 - y
    return y, 1 - x


def turn_label(line, degrees):
    """One line of a YOLO pose label (class, box centre and size, then x, y
    and visibility for each keypoint) for the image turned clockwise."""
    fields = line.split()
    values = [float(v) for v in fields[1:]]
    x, y = turn_point(values[0], values[1], degrees)
    w, h = values[2], values[3]
    if degrees != 180:
        w, h = h, w
    turned = [x, y, w, h]
    for i in range(4, len(values), 3):
        kx, ky, visibility = values[i : i + 3]
        # Unlabelled keypoints keep their placeholder position.
        if visibility > 0:
            kx, ky = turn_point(kx, ky, degrees)
        turned += [kx, ky, visibility]
    return " ".join([fields[0]] + [f"{v:.6f}" for v in turned])


def label_path(image):
    """Where Ultralytics looks for an image's label file."""
    head, _, tail = str(image).rpartition(f"{os.sep}images{os.sep}")
    return Path(head, "labels", tail).with_suffix(".txt")


def add_turned_copies(images, out, seed):
    """Turned copies of a share of the photos in the folder `images`, with
    their labels, under `out`/images and `out`/labels. Returns `out`/images."""
    out_images, out_labels = out / "images", out / "labels"
    done = out / "done"
    if done.exists():
        return out_images
    out_images.mkdir(parents=True, exist_ok=True)
    out_labels.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    jobs = []
    for image in sorted(images.iterdir()):
        if image.suffix.lower() not in IMAGE_SUFFIXES:
            continue
        degrees = rng.choice(list(TURNS)) if rng.random() < TURNED_SHARE else None
        if degrees and label_path(image).exists():
            jobs.append((image, degrees))

    def turn(job):
        image, degrees = job
        name = f"{image.stem}_turned{degrees}"
        # Decoded the way Ultralytics decodes it, so the labels still fit.
        picture = cv2.imdecode(np.fromfile(image, np.uint8), cv2.IMREAD_COLOR)
        cv2.imwrite(str(out_images / (name + image.suffix)), cv2.rotate(picture, TURNS[degrees]))
        lines = label_path(image).read_text().splitlines()
        turned = [turn_label(line, degrees) for line in lines if line.strip()]
        (out_labels / (name + ".txt")).write_text("\n".join(turned) + "\n")

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(turn, jobs))
    done.touch()
    print(f"{len(jobs)} turned copies of the photos in {images}")
    return out_images


def turned_dataset(data_yaml):
    """A dataset YAML for `data_yaml` plus turned copies of its photos."""
    data = check_det_dataset(data_yaml)  # downloads the dataset if needed
    if data["kpt_shape"][1] != 3:
        raise SystemExit("expected x, y and visibility for each keypoint")
    original = Path(data["path"])
    root = original.parent / f"{original.name}-turned"
    config = {"kpt_shape": data["kpt_shape"], "names": data["names"]}
    if "flip_idx" in data:
        config["flip_idx"] = data["flip_idx"]
    for seed, split in enumerate(("train", "val")):
        images = data[split]
        if not isinstance(images, str):
            raise SystemExit(f"expected one folder of {split} images")
        turned = add_turned_copies(Path(images), root / split, seed)
        config[split] = [images, str(turned)]
    path = root.with_suffix(".yaml")
    YAML.save(path, config)  # in the dialect Ultralytics' own parser reads
    return path


parser = argparse.ArgumentParser()
parser.add_argument("--epochs", type=int, help="default 50, or 25 carrying on from the first run")
parser.add_argument("--project", default="runs", help="where checkpoints go")
parser.add_argument("--rotate", action="store_true", help="the second run, adding turned copies")
parser.add_argument("--data", default="dog-pose.yaml", help="dataset YAML")
args = parser.parse_args()

settings.update({"sync": False})  # no usage analytics

project = Path(args.project)
name = "dog-turned" if args.rotate else "dog"
data = str(turned_dataset(args.data)) if args.rotate else args.data
run_dir = project / name
last = run_dir / "weights" / "last.pt"
if last.exists():
    model = YOLO(last)
    # Ultralytics drops the epoch and optimizer state when a run finishes;
    # resuming without them would quietly start a new run on its demo data.
    if model.ckpt.get("epoch", -1) >= 0 and model.ckpt.get("optimizer") is not None:
        print(f"resuming from {last}")
        model.train(resume=True)
    else:
        print(f"{run_dir} has finished training")
else:
    start, epochs, extra = "yolo26n-pose.pt", 50, {}
    if args.rotate:
        extra["degrees"] = TILT
        first = project / "dog" / "weights" / "best.pt"
        if first.exists():
            # Carrying on from the first run needs fewer epochs.
            start, epochs = first, 25
        else:
            print(f"no first run in {first.parent}, so starting from scratch")
    print(f"starting from {start}")
    YOLO(start).train(
        data=data,
        epochs=args.epochs or epochs,
        imgsz=640,
        project=args.project,
        name=name,
        exist_ok=True,
        plots=False,
        **extra,
    )

best = YOLO(run_dir / "weights" / "best.pt")
print(best.export(format="onnx", imgsz=640, simplify=True, dynamic=False))
