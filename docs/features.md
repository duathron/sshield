# features.json

The map as a machine-readable list. One object per feature (one part of the plan):

    {"id": "F001", "title": "...", "tier": "LIGHT|HIGH", "status": "failing", "smoke_test": "tests/test_x.py::test_name"}

- Every item starts as `"failing"`.
- Flip an item to `"passing"` only when its smoke test passes on `main`, in the PR that merges the part.
- Never delete or reword an item to make it pass. Add a new id instead.
- `tier` is the tier from `python3 -I scripts/tier.py origin/main` for the part's expected files.
- `tests/test_features.py` checks the shape. It cannot check that a flip is honest; the reviewer does.
- `features.json` is HIGH in `scripts/tier.py`: a status flip always gets a full review.
