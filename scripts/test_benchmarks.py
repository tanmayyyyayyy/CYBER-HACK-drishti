import unittest
from backend.benchmarks import metrics

class BenchmarkMetricsTests(unittest.TestCase):
    def test_duplicate_detections_count_as_false_positives(self):
        self.assertEqual(metrics([[0,0,1,1],[0,0,1,1]], [[0,0,1,1]]), dict(tp=1,fp=1,fn=0))

    def test_empty_predictions_and_negative_frames(self):
        self.assertEqual(metrics([], [[0,0,1,1]]), dict(tp=0,fp=0,fn=1))
        self.assertEqual(metrics([[0,0,1,1]], []), dict(tp=0,fp=1,fn=0))
        self.assertEqual(metrics([], []), dict(tp=0,fp=0,fn=0))

    def test_non_overlapping_boxes_do_not_match(self):
        self.assertEqual(metrics([[0,0,.2,.2]], [[.8,.8,1,1]]), dict(tp=0,fp=1,fn=1))
