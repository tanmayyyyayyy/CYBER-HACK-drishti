"""Repeatable source-frame detector benchmarks with optional exhaustive annotations."""
import json
import time

import cv2
import numpy as np
from backend import analysis, advanced_vision, forensics, store


def metrics(predictions, truth, threshold=.5):
    pairs = sorted(((analysis._iou(tuple(pred), tuple(box)), i, j)
                    for i, pred in enumerate(predictions) for j, box in enumerate(truth)), reverse=True)
    used_pred, used_truth = set(), set()
    for overlap, i, j in pairs:
        if overlap >= threshold and i not in used_pred and j not in used_truth:
            used_pred.add(i)
            used_truth.add(j)
    return dict(tp=len(used_pred), fp=len(predictions)-len(used_pred), fn=len(truth)-len(used_truth))


def init():
    with store.connect() as db:
        db.execute('CREATE TABLE IF NOT EXISTS benchmarks(id TEXT PRIMARY KEY, created_at TEXT NOT NULL, payload TEXT NOT NULL)')
        # Runs interrupted by a restart retain an explicit failure status.
        for row in db.execute('SELECT * FROM benchmarks').fetchall():
            result = json.loads(row['payload'])
            if result['status'] in ('queued', 'running'):
                result.update(status='failed', error='Service restarted. Run this benchmark again.')
                db.execute('UPDATE benchmarks SET payload=? WHERE id=?', (json.dumps(result), row['id']))


def save(result):
    with store.connect() as db:
        db.execute('INSERT OR REPLACE INTO benchmarks VALUES(?,?,?)', (result['id'], result['createdAt'], json.dumps(result)))


def list_runs():
    with store.connect() as db:
        return [json.loads(row['payload']) for row in db.execute('SELECT payload FROM benchmarks ORDER BY created_at DESC, rowid DESC LIMIT 50')]


def run(result, clip, samples, actor):
    cap = None
    try:
        result['status'] = 'running'
        save(result)
        started = time.perf_counter()
        detector = analysis.new_face_detector()
        result['initializationSeconds'] = time.perf_counter()-started
        cap = cv2.VideoCapture(clip['path'])
        latencies = {'person': [], 'face': [], 'SFace embedding': [], 'Crop enhancement': [], 'YOLO pose cue': []}
        counts = {name: dict(tp=0, fp=0, fn=0) for name in latencies}
        detections = {name: 0 for name in latencies}
        outputs = []
        for index, sample in enumerate(samples):
            if not forensics.seek_video_frame(cap, sample['time']):
                raise ValueError(f"Could not read requested frame at {sample['time']} seconds.")
            ok, frame = cap.retrieve()
            if not ok:
                raise ValueError('Video frame decode failed.')
            if index == 0:
                analysis.detect_person_boxes(frame)
                detector(frame)
            actual = forensics.video_frame_time(cap)
            h, w = frame.shape[:2]
            face_rows = []
            for name in ('person', 'face'):
                start = time.perf_counter()
                if name == 'person':
                    boxes = [list(box[:4]) for box in analysis.detect_person_boxes(frame)]
                else:
                    face_rows = detector(frame)
                    boxes = [[float(f[0]), float(f[1]), float(f[0]+f[2]), float(f[1]+f[3])] for f in face_rows]
                latencies[name].append((time.perf_counter()-start)*1000)
                detections[name] += len(boxes)
                normalized = [[x1/w,y1/h,x2/w,y2/h] for x1,y1,x2,y2 in boxes]
                if name in sample:
                    measured = metrics(normalized, sample[name])
                    for key, value in measured.items(): counts[name][key] += value
                outputs.append(dict(requestedTime=sample['time'], actualTime=actual, model=name, boxes=normalized))
            for face in face_rows[:3]:
                x,y,fw,fh = map(int, face[:4])
                crop = frame[max(0,y):max(0,y)+fh,max(0,x):max(0,x)+fw]
                if not crop.size: continue
                start = time.perf_counter()
                embedding, kind = analysis._extract_embedding(frame, face, crop)
                if embedding: latencies['SFace embedding'].append((time.perf_counter()-start)*1000)
                start = time.perf_counter()
                forensics.enhance_face_crop(crop)
                latencies['Crop enhancement'].append((time.perf_counter()-start)*1000)
            if advanced_vision._load_model(advanced_vision.POSE_WEIGHTS) is not None:
                start = time.perf_counter()
                advanced_vision.head_down(frame)
                latencies['YOLO pose cue'].append((time.perf_counter()-start)*1000)
            result['completedFrames'] = index+1
            save(result)
        rows = []
        for name, values in latencies.items():
            if not values: continue
            labelled = all(name in sample for sample in samples)
            tp, fp, fn = (counts[name][key] for key in ('tp','fp','fn'))
            precision = tp/(tp+fp) if tp+fp else None
            recall = tp/(tp+fn) if tp+fn else None
            f1 = 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None
            rows.append(dict(model=name, meanMs=float(np.mean(values)), p95Ms=float(np.percentile(values,95)),
                             inferenceFPS=1000/float(np.mean(values)), detections=detections[name],
                             accuracy={**counts[name], 'precision': precision, 'recall': recall, 'f1': f1} if labelled else None))
        result.update(status='completed', rows=rows, frames=outputs, elapsedSeconds=time.perf_counter()-started,
                      methodology='Full-frame detection. IoU >= 0.50, one-to-one matching. Detector warm-up excluded. Other stages include first inference overhead. Face stages use up to 3 detected crops per frame. FPS measures model inference only. Recognition, pose and enhancement accuracy require separate labelled protocols. Detection F1 is measured at a fixed IoU, not mAP.')
        save(result)
        with store.connect() as db:
            store.append_audit(db, 'benchmark.completed', result['id'], f"Measured {len(samples)} frames", actor_id=actor)
    except Exception as exc:
        result.update(status='failed', error=str(exc))
        save(result)
    finally:
        if cap is not None: cap.release()
