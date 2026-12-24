"""python to_webp.py RENDER_DIR OUT_DIR: compress the renders for the shop (needs pillow, numpy).
Caught shadows run to the frame edge, so fade them out there or they end in a hard line."""
import pathlib
import sys

import numpy as np
from PIL import Image

src, dst = map(pathlib.Path, sys.argv[1:3])
for f in src.glob("*.png"):
    im = Image.open(f)
    if im.mode == "RGBA":
        px = np.asarray(im).copy()
        h, w = px.shape[:2]
        ramp = lambda n: np.clip(np.minimum(np.arange(n), n - 1 - np.arange(n)) / (.2 * n), 0, 1)  # noqa: E731
        fade = np.minimum.outer(ramp(h), ramp(w))
        fade = fade * fade * (3 - 2 * fade)
        a = px[..., 3] / 255
        solid = np.clip((a - .75) / .2, 0, 1)  # the product itself stays opaque
        px[..., 3] = (a * (solid + (1 - solid) * fade) * 255).astype("uint8")
        im = Image.fromarray(px)
    im.save(dst / (f.stem + ".webp"), quality=86, method=5)
