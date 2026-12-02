"""Conservative, within-analysis grouping of face crops for investigator review."""
from __future__ import annotations

import numpy as np

from backend import store

# Pairwise verification thresholds are too permissive for clustering many crops.
# Use a stricter local threshold and leave low-quality faces ungrouped.
# Conservative grouping threshold: uncertain/occluded crops stay separate for
# investigator review instead of being presented as one person.
SIMILARITY_THRESHOLD = 0.78
UNRELIABLE_FLAGS = {"low resolution", "low face confidence", "partial face", "turned face",
                    "possible mask", "possible helmet", "possible cap / headgear"}


def group_candidates(rows: list[dict]) -> list[dict]:
    """Group by continuous person track first, then conservative SFace similarity.

    These are review groups, not verified identities. Tracks without usable
    embeddings remain separate unless their local person tracker is continuous.
    """
    groups: list[dict] = []
    track_groups: dict[tuple[str, str, int], int] = {}
    for row in sorted(rows, key=lambda item: (float(item["frame_seconds"]), int(item["track_id"]), item["id"])):
        descriptor = np.asarray(store.json_load(row.get("descriptor_json"), []), dtype=np.float32)
        flags = set(store.json_load(row.get("flags_json"), []))
        needs_review = bool(flags & UNRELIABLE_FLAGS)
        if needs_review:
            descriptor = None
        if descriptor is not None and (descriptor.shape != (128,) or not np.isfinite(descriptor).all()):
            descriptor = None
        elif descriptor is not None and np.linalg.norm(descriptor) > 0:
            descriptor = descriptor / np.linalg.norm(descriptor)
        elif descriptor is not None:
            descriptor = None

        frame_seconds = float(row["frame_seconds"])
        # Older/imported candidate rows may not carry an analysis ID. Keep
        # their tracks scoped to the clip rather than failing the whole review.
        track_key = (row["clip_id"], row.get("analysis_id", ""), int(row["track_id"]))

        def conflicts(group):
            occupants = group["tracksByTime"].get(frame_seconds, set())
            return row["track_id"] > 0 and bool(occupants - {track_key})

        # Keep weak face crops together only when the person tracker is continuous;
        # they remain explicitly labelled for review and never merge by embedding.
        group_index = track_groups.get(track_key) if row["track_id"] > 0 else None
        if group_index is not None and conflicts(groups[group_index]):
            group_index = None
        match_similarity = None
        if group_index is None and descriptor is not None:
            best_similarity = SIMILARITY_THRESHOLD
            for index, group in enumerate(groups):
                if group["clipId"] != row["clip_id"] or group["embeddingCount"] == 0 or conflicts(group):
                    continue
                similarities = [float(descriptor @ member) for member in group["embeddings"]]
                similarity = min(similarities) if similarities else -1.0
                if similarity >= best_similarity:
                    group_index, best_similarity = index, similarity
                    match_similarity = similarity

        if group_index is None:
            group_index = len(groups)
            groups.append({
                "clipId": row["clip_id"], "candidateIds": [], "trackIds": set(), "tracksByTime": {},
                "start": float(row["frame_seconds"]), "end": float(row["frame_seconds"]),
                "bestCandidateId": row["id"], "bestScore": float(row["score"]),
                "embeddingSum": np.zeros(128, dtype=np.float32), "embeddingCount": 0,
                "embeddings": [], "methods": set(), "matchSimilarities": [], "unverified": needs_review,
            })
        group = groups[group_index]
        group["candidateIds"].append(row["id"])
        group["unverified"] = group["unverified"] or needs_review
        if row["track_id"] > 0:
            group["tracksByTime"].setdefault(frame_seconds, set()).add(track_key)
            group["trackIds"].add(int(row["track_id"]))
            track_groups[track_key] = group_index
        group["end"] = float(row["frame_seconds"])
        if descriptor is not None:
            group["embeddingSum"] += descriptor
            group["embeddingCount"] += 1
            group["embeddings"].append(descriptor.copy())
        if match_similarity is not None:
            group["matchSimilarities"].append(match_similarity)
            group["methods"].add("SFace similarity assist")
        if row["track_id"] > 0:
            group["methods"].add("Person track continuity")
        if float(row["score"]) > group["bestScore"]:
            group["bestCandidateId"] = row["id"]
            group["bestScore"] = float(row["score"])

    # Compare completed track fragments using repeated agreement, even when
    # individual crops had low confidence. Repeated overlap or clear concurrent faces block merging.
    rows_by_id = {row["id"]: row for row in rows}

    def fragments(group):
        vectors = []
        for candidate_id in group["candidateIds"]:
            row = rows_by_id[candidate_id]
            flags = set(store.json_load(row.get("flags_json"), []))
            if flags & (UNRELIABLE_FLAGS - {"low face confidence"}):
                continue
            vector = np.asarray(store.json_load(row.get("descriptor_json"), []), dtype=np.float32)
            if vector.shape == (128,) and np.isfinite(vector).all():
                norm = np.linalg.norm(vector)
                if norm > 0:
                    vectors.append(vector / norm)
        return np.asarray(vectors)

    def credible_times(group):
        return {
            float(rows_by_id[candidate_id]["frame_seconds"])
            for candidate_id in group["candidateIds"]
            if not set(store.json_load(rows_by_id[candidate_id].get("flags_json"), [])) & UNRELIABLE_FLAGS
        }

    track_vectors = [fragments(group) for group in groups]
    clear_times = [credible_times(group) for group in groups]
    for index, group in enumerate(groups):
        if not group["trackIds"] or len(track_vectors[index]) < 3:
            continue
        matches = []
        for other_index in range(index):
            other = groups[other_index]
            if (not other["candidateIds"] or not other["trackIds"]
                    or group["clipId"] != other["clipId"]
                    or clear_times[index] & clear_times[other_index]
                    or len(track_vectors[other_index]) < 3):
                continue
            overlap = group["tracksByTime"].keys() & other["tracksByTime"].keys()
            if overlap and len(overlap) > .1 * min(len(group["tracksByTime"]), len(other["tracksByTime"])):
                continue
            similarities = track_vectors[index] @ track_vectors[other_index].T
            support = min(np.median(similarities.max(axis=0)), np.median(similarities.max(axis=1)))
            if support >= SIMILARITY_THRESHOLD and np.median(similarities) >= .62:
                matches.append((float(support), other_index))
        if len(matches) != 1:
            continue
        support, other_index = matches[0]
        other = groups[other_index]
        other["candidateIds"].extend(group["candidateIds"])
        other["trackIds"].update(group["trackIds"])
        for timestamp, tracks in group["tracksByTime"].items():
            other["tracksByTime"].setdefault(timestamp, set()).update(tracks)
        clear_times[other_index].update(clear_times[index])
        other["end"] = max(other["end"], group["end"])
        other["unverified"] = other["unverified"] or group["unverified"]
        other["methods"].update(group["methods"], {"Track fragment similarity assist"})
        other["matchSimilarities"].extend(group["matchSimilarities"])
        other["matchSimilarities"].append(support)
        if group["bestScore"] > other["bestScore"]:
            other["bestScore"] = group["bestScore"]
            other["bestCandidateId"] = group["bestCandidateId"]
        track_vectors[other_index] = np.concatenate((track_vectors[other_index], track_vectors[index]))
        group["candidateIds"].clear()

    output = []
    for index, group in enumerate((group for group in groups if group["candidateIds"]), start=1):
        output.append({
            "id": f"person-{index:02}",
            "label": (f"Review candidate {index:02}" if group["unverified"]
                      else f"Track {min(group['trackIds']):02}" if len(group["trackIds"]) == 1
                      else f"Possible group {index:02}" if group["trackIds"] or group["embeddingCount"] > 1
                      else f"Untracked frame {index:02}"),
            "candidateIds": group["candidateIds"],
            "trackIds": sorted(group["trackIds"]),
            "frameCount": len(group["candidateIds"]),
            "start": group["start"],
            "end": group["end"],
            "bestCandidateId": group["bestCandidateId"],
            "groupingMethod": ", ".join(sorted(group["methods"])) or "Separate review group; no match signal",
            "minimumSFaceSimilarity": round(min(group["matchSimilarities"]), 3) if group["matchSimilarities"] else None,
        })
    return output
