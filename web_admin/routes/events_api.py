"""Admin-panel ingestion + review endpoints.

- User device -> POST /api/events
- Admin UI -> GET /api/admin/events
- Admin UI -> POST /api/admin/events/<id>/decision

This is a lightweight prototype implementation using SQLite.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict

from flask import Blueprint, current_app, jsonify, request

from ..storage.event_db import AdminEventDB


bp = Blueprint('events_api', __name__)
logger = logging.getLogger(__name__)


def _get_db() -> AdminEventDB:
    db: AdminEventDB | None = current_app.config.get('ADMIN_EVENT_DB')
    if db is None:
        db_path = Path(current_app.root_path) / 'data' / 'admin_events.db'
        db = AdminEventDB(db_path)
        current_app.config['ADMIN_EVENT_DB'] = db
    return db


@bp.route('/api/events', methods=['POST'])
def ingest_event():
    """Ingest an event from a user device."""
    try:
        payload = request.get_json(force=True, silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({'error': 'invalid payload'}), 400

        event_id = _get_db().insert_event(payload)
        return jsonify({'success': True, 'id': event_id})
    except Exception as e:
        logger.exception('Event ingest failed')
        return jsonify({'error': str(e)}), 500


@bp.route('/api/admin/events', methods=['GET'])
def list_events():
    """List stored events for admin review."""
    status = request.args.get('status')
    limit = request.args.get('limit', 100, type=int)
    try:
        events = _get_db().list_events(status=status, limit=limit)
        return jsonify({'events': events, 'count': len(events)})
    except Exception as e:
        logger.exception('List events failed')
        return jsonify({'error': str(e)}), 500


def _compute_shap_for_event(event_payload: Dict[str, Any]) -> Dict[str, Any] | None:
    """Compute SHAP explanation if the event payload contains required model inputs.

    This is intentionally best-effort; if anything is missing, return None.
    """
    payload = event_payload.get('payload') if isinstance(event_payload.get('payload'), dict) else {}
    det = payload.get('detection') if isinstance(payload.get('detection'), dict) else {}

    pred_class = det.get('predicted_class')
    prob_vec = det.get('probabilities_vector')
    features = det.get('lgbm_features')

    if pred_class is None or prob_vec is None or features is None:
        return None

    def _coerce_feature_names(names: Any) -> list[str] | None:
        if not names:
            return None
        if isinstance(names, (list, tuple)):
            out = [str(x) for x in names if str(x).strip()]
            return out or None
        return None

    def _align_vector(vec: Any, expected_n: int) -> list[float]:
        try:
            arr = [float(x) for x in (vec or [])]
        except Exception:
            arr = []
        if expected_n <= 0:
            return arr
        if len(arr) < expected_n:
            arr = arr + [0.0] * (expected_n - len(arr))
        elif len(arr) > expected_n:
            arr = arr[:expected_n]
        return arr

    try:
        import numpy as np
        from ids_runtime.utils.explainer import SHAPExplainer
        import lightgbm as lgb
        import json

        root = Path(current_app.root_path).parent
        models_dir = root / 'ids_runtime' / 'models'
        model = lgb.Booster(model_file=str(models_dir / 'lgbm_model.txt'))

        expected_features = None
        try:
            expected_features = int(model.num_feature())
        except Exception:
            expected_features = None

        # Feature names: prefer those shipped with the model if present.
        feature_names = None
        try:
            feature_names = _coerce_feature_names(getattr(model, 'feature_name', lambda: None)())
        except Exception:
            feature_names = None

        # If model has generic names, use our curated list when compatible.
        curated = None
        feature_names_path = models_dir / 'feature_names_129.txt'
        if feature_names_path.exists():
            curated = [ln.strip() for ln in feature_names_path.read_text(encoding='utf-8').splitlines() if ln.strip()]
        if curated:
            if expected_features is None or len(curated) == expected_features:
                feature_names = curated
            else:
                # Best-effort: align curated list to expected length.
                if len(curated) > expected_features:
                    feature_names = curated[:expected_features]
                else:
                    feature_names = curated + [f'f_{i}' for i in range(len(curated), expected_features)]

        if expected_features is not None and feature_names and len(feature_names) != expected_features:
            # Final guard: keep explainer indexing safe.
            if len(feature_names) > expected_features:
                feature_names = feature_names[:expected_features]
            else:
                feature_names = feature_names + [f'f_{i}' for i in range(len(feature_names), expected_features)]

        explainer = SHAPExplainer(model=model, feature_names=feature_names)

        # Label mapping
        labels_path = models_dir / 'label_mapping.json'
        attack_labels = {}
        if labels_path.exists():
            attack_labels = json.loads(labels_path.read_text(encoding='utf-8'))

        if expected_features is None:
            expected_features = len(feature_names or []) or None
        if expected_features is None:
            # Fallback to whatever we received.
            expected_features = len(features) if isinstance(features, (list, tuple)) else 0

        aligned_features = _align_vector(features, int(expected_features))

        features_arr = np.asarray(aligned_features, dtype=float).reshape(1, -1)
        probs_arr = np.asarray(prob_vec, dtype=float)

        exp = explainer.explain_prediction(
            features=features_arr,
            prediction=int(pred_class),
            probabilities=probs_arr,
            attack_labels=attack_labels,
            top_k=5,
        )
        return exp
    except Exception:
        logger.exception('SHAP computation failed')
        return None


@bp.route('/api/admin/events/<int:event_id>', methods=['GET'])
def get_event_detail(event_id: int):
    """Get one stored event, including full payload and any stored SHAP."""
    try:
        ev = _get_db().get_event(event_id)
        if not ev:
            return jsonify({'error': 'not found'}), 404
        return jsonify({'event': ev})
    except Exception as e:
        logger.exception('Get event detail failed')
        return jsonify({'error': str(e)}), 500


@bp.route('/api/admin/events/<int:event_id>/decision', methods=['POST'])
def decide_event(event_id: int):
    """Approve/reject an event. On approve, compute SHAP if possible."""
    try:
        body = request.get_json(force=True, silent=True) or {}
        decision = str(body.get('decision') or '').lower()
        comment = body.get('comment')

        if decision not in ('approved', 'rejected'):
            return jsonify({'error': 'decision must be approved or rejected'}), 400

        db = _get_db()
        db.set_decision(event_id, decision, comment=comment)

        shap = None
        if decision == 'approved':
            event_payload = db.get_event_payload(event_id) or {}
            shap = _compute_shap_for_event(event_payload)
            if shap is not None:
                db.set_shap(event_id, shap)

        return jsonify({'success': True, 'id': event_id, 'decision': decision, 'shap': shap})
    except Exception as e:
        logger.exception('Decision failed')
        return jsonify({'error': str(e)}), 500
