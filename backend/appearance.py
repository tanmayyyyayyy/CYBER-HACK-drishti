from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np


_HUE_NAMES = (
    (8, "red"), (20, "orange"), (35, "yellow"), (82, "green"),
    (100, "cyan"), (132, "blue"), (160, "purple"), (170, "pink"), (180, "red"),
)


def _color_name(patch: np.ndarray) -> str | None:
    if patch is None or patch.size == 0:
        return None
    hsv = cv2.cvtColor(patch, cv2.COLOR_BGR2HSV).reshape(-1, 3)
    visible = hsv[:, 2] >= 22
    if not np.any(visible):
        return "black / very dark"
    colors = hsv[visible]
    chromatic = colors[colors[:, 1] >= 36]
    if len(chromatic) < max(12, len(colors) * 0.08):
        brightness = float(np.median(colors[:, 2]))
        return "white / light gray" if brightness > 205 else "gray" if brightness > 82 else "black / very dark"
    hue = float(np.median(chromatic[:, 0]))
    return next(name for bound, name in _HUE_NAMES if hue < bound)


def _region(frame: np.ndarray, bbox: list[int], y0: float, y1: float) -> np.ndarray:
    x1, y1_box, x2, y2_box = bbox
    width, height = x2 - x1, y2_box - y1_box
    left, right = x1 + int(width * 0.16), x1 + int(width * 0.84)
    top, bottom = y1_box + int(height * y0), y1_box + int(height * y1)
    return frame[max(0, top):min(frame.shape[0], bottom), max(0, left):min(frame.shape[1], right)]


def analyze_track_colors(video_path: Path, observations: list[dict[str, Any]], track_id: int) -> dict[str, Any]:
    """Summarize sampled clothing-region colors from source frames, without semantic identity claims."""
    track_frames = [item for item in observations if item.get("trackId") == track_id and isinstance(item.get("bbox"), list)]
    if not track_frames:
        return {"available": False, "reason": "No source-linked person boxes were recorded for this track."}
    stride = max(1, len(track_frames) // 8)
    selected = track_frames[::stride][:8]
    cap = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        return {"available": False, "reason": "The original footage could not be decoded for appearance review."}
    samples: dict[str, list[str]] = {"upper garment": [], "trousers / lower garment": [], "footwear area": [], "head region": []}
    times: list[float] = []
    try:
        for item in selected:
            seconds = float(item.get("time", 0))
            cap.set(cv2.CAP_PROP_POS_MSEC, seconds * 1000)
            ok, frame = cap.read()
            if not ok or frame is None:
                continue
            bbox = [int(v) for v in item["bbox"][:4]]
            x1, y1, x2, y2 = bbox
            if x2 <= x1 or y2 <= y1:
                continue
            # Inspect observed pixels only. Zones are approximate person-box slices, not object segmentation.
            zones = {
                "head region": (0.02, 0.18),
                "upper garment": (0.32, 0.60),
                "trousers / lower garment": (0.60, 0.88),
                "footwear area": (0.88, 0.99),
            }
            for label, (top, bottom) in zones.items():
                color = _color_name(_region(frame, bbox, top, bottom))
                if color:
                    samples[label].append(color)
            times.append(seconds)
    finally:
        cap.release()
    if not times:
        return {"available": False, "reason": "No readable source frames were available for this person track."}
    regions = []
    for name, colors in samples.items():
        if colors:
            values, counts = np.unique(np.asarray(colors), return_counts=True)
            dominant = str(values[int(np.argmax(counts))])
            regions.append({"region": name, "dominantColor": dominant, "framesObserved": len(colors)})
        else:
            regions.append({"region": name, "dominantColor": "unavailable", "framesObserved": 0})
    return {
        "available": True,
        "trackId": track_id,
        "method": "Local HSV color summary from approximate slices of person-detection boxes in original frames.",
        "sourceTimes": sorted(set(round(value, 3) for value in times)),
        "regions": regions,
        "limitations": [
            "These are approximate pixel-color summaries, not AI object segmentation or confirmed clothing labels.",
            "Head-region color does not establish that a cap or helmet is present; eyewear color is not inferred.",
            "Lighting, compression, shadows, background overlap, and camera white balance can change apparent color.",
            "Use the original source frame to verify each observation; no hidden detail is generated.",
        ],
    }
