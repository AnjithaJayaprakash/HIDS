"""Admin UI pages for reviewing synced device events.

These are human-facing HTML pages; the underlying data APIs live in
web_admin.routes.events_api.
"""

from __future__ import annotations

from flask import Blueprint, render_template, request


bp = Blueprint('admin_events', __name__, url_prefix='/admin')


@bp.route('/events')
def events_list_page():
    status = request.args.get('status') or 'pending'
    return render_template('admin_events.html', default_status=status)


@bp.route('/events/<int:event_id>')
def event_detail_page(event_id: int):
    return render_template('admin_event_detail.html', event_id=event_id)
