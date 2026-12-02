from __future__ import annotations

import json
import unittest

import numpy as np

from backend.person_groups import group_candidates


class PersonGroupTests(unittest.TestCase):
    def test_fragment_merge_keeps_prior_similarity_observations(self):
        first = np.zeros(128, dtype=np.float32)
        first[0] = 1
        second = np.zeros(128, dtype=np.float32)
        second[:2] = (0.82, np.sqrt(1 - 0.82**2))
        weak_match = np.zeros(128, dtype=np.float32)
        weak_match[:2] = (0.296, np.sqrt(1 - 0.296**2))

        def row(candidate_id, time, track, vector, flags=()):
            return {
                "id": candidate_id, "clip_id": "clip-a", "frame_seconds": time,
                "track_id": track, "score": 70,
                "descriptor_json": json.dumps(vector.tolist()),
                "flags_json": json.dumps(list(flags)),
            }

        rows = [row(f"a-{time}", time, 1, first) for time in (1, 2, 3)]
        rows.append(row("a-similarity", 4, 0, first))
        rows.append(row("b-weak", 5, 2, second, ("low face confidence",)))
        rows.extend(row(f"b-{time}", time, 2, second) for time in (6, 7, 8))
        rows.append(row("b-similarity", 9, 0, weak_match))

        groups = group_candidates(rows)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["candidateIds"]), len(rows))
        self.assertLess(groups[0]["minimumSFaceSimilarity"], 0.82)

    def test_tracks_and_sface_similarity_group_candidate_frames_conservatively(self):
        same = np.zeros(128, dtype=np.float32)
        same[0] = 1
        different = np.zeros(128, dtype=np.float32)
        different[1] = 1
        borderline = np.zeros(128, dtype=np.float32)
        borderline[0] = 0.395
        borderline[2] = np.sqrt(1 - borderline[0] ** 2)
        strong = np.zeros(128, dtype=np.float32)
        strong[0] = 0.82
        strong[2] = np.sqrt(1 - strong[0] ** 2)

        def row(candidate_id, timestamp, track, descriptor):
            return {
                "id": candidate_id, "clip_id": "clip-a", "frame_seconds": timestamp,
                "track_id": track, "score": 70,
                "descriptor_json": json.dumps(descriptor.tolist()),
                "flags_json": json.dumps([]),
            }

        groups = group_candidates([
            row("a", 1, 1, same),
            row("b", 2, 7, strong),
            row("c", 3, 9, different),
            row("d", 4, 0, borderline),
            {**row("e", 5, 0, same), "flags_json": json.dumps(["low resolution"])},
        ])

        self.assertEqual(len(groups), 4)
        self.assertEqual(groups[0]["candidateIds"], ["a", "b"])
        self.assertEqual(groups[0]["trackIds"], [1, 7])
        self.assertIn("SFace similarity assist", groups[0]["groupingMethod"])
        self.assertEqual(groups[0]["label"], "Possible group 01")
        self.assertEqual(groups[1]["candidateIds"], ["c"])
        self.assertEqual(groups[2]["candidateIds"], ["d"])
        self.assertEqual(groups[3]["candidateIds"], ["e"])


if __name__ == "__main__":
    unittest.main()
