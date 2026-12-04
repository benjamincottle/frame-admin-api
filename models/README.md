# Models

`dog-pose.onnx` finds dogs' heads when photos are added, so the frame can draw
Santa hats on them in December (`src/heads.rs`). Make it with
`train_dog_pose.py`.

`dog-pose-turned.onnx` is optional. It is the same kind of model, also trained
on photos turned on their side and upside down (`train_dog_pose.py --rotate`),
and gives a second opinion:

- When the two models disagree about which way up a dog is, the hat follows
  this one. The first model was never shown a dog upside down, so it puts the
  hat on the chin.
- It also finds dogs on their backs that the first model misses.

Otherwise the first model's hats are used, as they sit more precisely. With
the second model, adding a photo takes about twice as long and about 20 MB more
memory. The rules for combining them (`with_second_opinion`) were checked
against these two models, so check the hats again after retraining either one.

Without them the service still works: it logs `no dog model` at startup and
adds photos with no heads. `DOG_POSE_MODEL` and `DOG_POSE_TURNED_MODEL`
override the paths, `models/dog-pose.onnx` and `models/dog-pose-turned.onnx`,
which are relative to the working directory (`/app` in the image).
