"""GUI-02 negative authority and request-bound confirmation regressions."""
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

import pytest

from agent_mesh.gui_server import MeshGuiServerHandle


def request(handle, path, payload=None, *, cookie='', csrf='', origin=True):
    headers = {'Content-Type': 'application/json'}
    if cookie:
        headers['Cookie'] = cookie
    if csrf:
        headers['X-Mesh-CSRF'] = csrf
    if origin:
        headers['Origin'] = handle.base_url.rstrip('/')
    req = urllib.request.Request(handle.base_url.rstrip('/') + path,
                                 data=json.dumps(payload).encode() if payload is not None else None,
                                 headers=headers)
    try:
        res = urllib.request.urlopen(req)
    except urllib.error.HTTPError as exc:
        res = exc
    with res:
        return res.code, dict(res.headers), json.load(res)


@pytest.fixture
def operator_server(tmp_path: Path):
    workspace = tmp_path/'work'
    workspace.mkdir()
    state = tmp_path/'state'
    state.mkdir()
    obs = tmp_path/'observer.token'
    op = tmp_path/'operator.token'
    obs.write_text('synthetic-observer-gui02', encoding='utf-8')
    op.write_text('synthetic-operator-gui02', encoding='utf-8')
    handle = MeshGuiServerHandle(workspace=workspace, state_dir=state, token_file=obs,
        enable_operator=True, operator_token_file=op,
        operator_profiles={'fixture': [sys.executable, '-c', "print('gui02-fixed-profile')"]})
    handle.start_in_background()
    yield handle
    handle.close()


def login(handle, role='operator'):
    path='/gui/operator/session' if role=='operator' else '/gui/session'
    code, headers, payload = request(handle, path, {'token':'synthetic-'+role+'-gui02'})
    assert code == 200
    return headers['Set-Cookie'].split(';')[0], payload.get('csrf','')


def test_observer_cannot_prepare_operator_action(operator_server):
    cookie, _ = login(operator_server,'observer')
    code, _, _ = request(operator_server, '/gui/operator/prepare',
                         {'action':'start','request_id':'r','payload':{'profile_id':'fixture'}},
                         cookie=cookie, csrf='observer-cannot-upgrade')
    assert code == 403


def test_operator_requires_same_origin_and_csrf(operator_server):
    cookie, csrf=login(operator_server)
    payload={'action':'start','request_id':'r','payload':{'profile_id':'fixture'}}
    assert request(operator_server,'/gui/operator/prepare',payload,cookie=cookie)[0] == 403
    assert request(operator_server,'/gui/operator/prepare',payload,cookie=cookie,csrf=csrf,origin=False)[0] == 403


def test_operator_cannot_supply_arbitrary_argv(operator_server):
    cookie,csrf=login(operator_server)
    payload={'action':'start','request_id':'r','payload':{'profile_id':'fixture','argv':['arbitrary-shell']}}
    assert request(operator_server,'/gui/operator/prepare',payload,cookie=cookie,csrf=csrf)[0] == 400


def command(handle, cookie, csrf, action, payload, request_id):
    body = {'action': action, 'payload': payload, 'request_id': request_id}
    code, _, prepared = request(handle, '/gui/operator/prepare', body, cookie=cookie, csrf=csrf)
    assert code == 200, prepared
    body['confirmation'] = prepared['confirmation']
    code, _, result = request(handle, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)
    assert code == 200, result
    return body, result


def wait_task(service, task_id, predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        task = service.task_service.get_task(task_id)
        if task and predicate(task):
            return task
        time.sleep(.01)
    raise AssertionError(f'task did not reach requested state: {task}')


@pytest.mark.windows_only
def test_operator_real_dispatch_is_canonical_and_commit_is_idempotent(operator_server):
    cookie, csrf = login(operator_server)
    service = operator_server._httpd.operator_service
    body, result = command(operator_server, cookie, csrf, 'start', {'profile_id': 'fixture'}, 'start-once')
    task_id = result['task_id']
    task = wait_task(service, task_id, lambda t: t.get('outcome') == 'completed')
    assert task['cli_exit'] == 0
    assert task['cleanup_state'] == 'verified'
    assert service.task_service.get_events(task_id=task_id)
    code, _, repeated = request(operator_server, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)
    assert code == 200 and repeated == result
    assert len(service.task_service._book.all()) == 1
    code, _, viewed = request(operator_server, '/gui/api/tasks/' + task_id, cookie=cookie)
    assert code == 200
    assert task_id in json.dumps(viewed)


@pytest.mark.windows_only
def test_operator_live_cancel_uses_canonical_cleanup(operator_server):
    service = operator_server._httpd.operator_service
    service.profiles['long'] = (sys.executable, '-c', 'import time;time.sleep(60)')
    cookie, csrf = login(operator_server)
    _, result = command(operator_server, cookie, csrf, 'start', {'profile_id': 'long'}, 'long')
    task_id = result['task_id']
    wait_task(service, task_id, lambda t: t.get('pid') is not None)
    _, canceled = command(operator_server, cookie, csrf, 'cancel', {'task_id': task_id}, 'cancel')
    assert canceled.get('stop_confirmed') is not True or canceled.get('cleanup_state') == 'verified'
    final = wait_task(service, task_id, lambda t: t.get('outcome') == 'canceled')
    assert final['stop_confirmed'] is True
    assert final['cleanup_state'] == 'verified'


def test_operator_confirmation_cannot_cross_sessions_or_change_payload(operator_server):
    cookie, csrf = login(operator_server)
    other_cookie, other_csrf = login(operator_server)
    body = {'action': 'start', 'request_id': 'bound', 'payload': {'profile_id': 'fixture'}}
    code, _, prepared = request(operator_server, '/gui/operator/prepare', body, cookie=cookie, csrf=csrf)
    assert code == 200
    body['confirmation'] = prepared['confirmation']
    assert request(operator_server, '/gui/operator/commit', body, cookie=other_cookie, csrf=other_csrf)[0] == 403
    changed = {**body, 'payload': {'profile_id': 'fixture', 'budget_s': 2}}
    assert request(operator_server, '/gui/operator/commit', changed, cookie=cookie, csrf=csrf)[0] == 403
    service = operator_server._httpd.operator_service
    service._confirmations[prepared['confirmation']].expires = time.monotonic() - 1
    assert request(operator_server, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)[0] == 403
    assert not service.task_service._book.all()


def test_operator_permission_cas_and_context_binding(operator_server):
    service = operator_server._httpd.operator_service
    task_id = 'permission-fixture'
    service.task_service.register_task(task_id, service.owner_key)
    perm = service.task_service.create_permission(owner_key=service.owner_key, session_id='s', turn_id='t',
        request_id='ask', operation='write result.txt', task_id=task_id,
        options=[{'optionId': 'yes', 'kind': 'allow_once'}, {'optionId': 'no', 'kind': 'reject_once'}])
    cookie, csrf = login(operator_server)
    payload = {'permission_id': perm['permission_id'], 'option_id': 'yes'}
    body, result = command(operator_server, cookie, csrf, 'resolve_permission', payload, 'decision')
    assert result['status'] == 'resolved' and result['selected_option_id'] == 'yes'
    assert request(operator_server, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)[2] == result
    events = service.task_service.get_events(task_id=task_id)
    assert sum(e['kind'] == 'permission_resolved' for e in events) == 1
    assert request(operator_server, '/gui/operator/prepare',
        {'action': 'resolve_permission', 'request_id': 'late', 'payload': payload}, cookie=cookie, csrf=csrf)[0] == 403


def test_operator_expired_permission_has_no_resolution(operator_server):
    service = operator_server._httpd.operator_service
    perm = service.task_service.create_permission(owner_key=service.owner_key, session_id='s', turn_id='t',
        request_id='ask-expired', operation='write denied.txt', timeout_s=.001,
        options=[{'optionId': 'yes', 'kind': 'allow_once'}])
    time.sleep(.01)
    cookie, csrf = login(operator_server)
    assert request(operator_server, '/gui/operator/prepare', {'action': 'resolve_permission',
        'request_id': 'expired', 'payload': {'permission_id': perm['permission_id'], 'option_id': 'yes'}},
        cookie=cookie, csrf=csrf)[0] == 403
    assert service.task_service.get_permission(perm['permission_id'])['status'] != 'resolved'


def test_injected_operator_service_must_use_same_runtime(tmp_path):
    from agent_mesh.operator_service import GuiOperatorService
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    other = tmp_path / 'other'
    other.mkdir()
    state = tmp_path / 'state'
    state.mkdir()
    observer = tmp_path / 'observer.token'
    operator = tmp_path / 'operator.token'
    observer.write_text('observer-distinct')
    operator.write_text('operator-distinct')
    service = GuiOperatorService(workspace=other, state_dir=tmp_path/'other_state', profiles={})
    try:
        with pytest.raises(ValueError, match='runtime'):
            MeshGuiServerHandle(workspace=workspace, state_dir=state, token_file=observer,
                enable_operator=True, operator_token_file=operator, operator_service=service)
    finally:
        service.close()


def test_credentials_cannot_upgrade_roles_and_logout_revokes_confirmation(operator_server):
    assert request(operator_server, '/gui/operator/session', {'token': 'synthetic-observer-gui02'})[0] == 401
    assert request(operator_server, '/gui/session', {'token': 'synthetic-operator-gui02'})[0] == 401
    cookie, csrf = login(operator_server)
    body = {'action': 'start', 'request_id': 'revoke', 'payload': {'profile_id': 'fixture'}}
    code, _, prepared = request(operator_server, '/gui/operator/prepare', body, cookie=cookie, csrf=csrf)
    assert code == 200
    body['confirmation'] = prepared['confirmation']
    assert request(operator_server, '/gui/operator/logout', {}, cookie=cookie, csrf=csrf)[0] == 200
    assert request(operator_server, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)[0] == 403
    assert not operator_server._httpd.operator_service.task_service._book.all()


def test_operator_rejects_foreign_permission_and_stale_canonical_context(operator_server):
    service = operator_server._httpd.operator_service
    options = [{'optionId': 'yes', 'kind': 'allow_once'}, {'optionId': 'no', 'kind': 'reject_once'}]
    foreign = service.task_service.create_permission(owner_key='other-owner', session_id='s', turn_id='t',
        request_id='foreign', operation='write other.txt', options=options)
    cookie, csrf = login(operator_server)
    assert request(operator_server, '/gui/operator/prepare', {'action': 'resolve_permission',
        'request_id': 'foreign', 'payload': {'permission_id': foreign['permission_id'], 'option_id': 'yes'}},
        cookie=cookie, csrf=csrf)[0] == 403
    own = service.task_service.create_permission(owner_key=service.owner_key, session_id='s', turn_id='t',
        request_id='stale', operation='write own.txt', options=options)
    body = {'action': 'resolve_permission', 'request_id': 'stale',
            'payload': {'permission_id': own['permission_id'], 'option_id': 'yes'}}
    code, _, prepared = request(operator_server, '/gui/operator/prepare', body, cookie=cookie, csrf=csrf)
    assert code == 200
    body['confirmation'] = prepared['confirmation']
    service.task_service.resolve_permission(own['permission_id'], decision='no', selected_option_id='no', caller=service.owner_key)
    assert request(operator_server, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)[0] == 403
    assert service.task_service.get_permission(own['permission_id'])['selected_option_id'] == 'no'


def test_operator_reject_once_is_canonical_and_cannot_be_replayed_as_allow(operator_server):
    service = operator_server._httpd.operator_service
    permission = service.task_service.create_permission(owner_key=service.owner_key, session_id='s', turn_id='t',
        request_id='reject', operation='write denied.txt',
        options=[{'optionId': 'yes', 'kind': 'allow_once'}, {'optionId': 'no', 'kind': 'reject_once'}])
    cookie, csrf = login(operator_server)
    body, result = command(operator_server, cookie, csrf, 'resolve_permission',
        {'permission_id': permission['permission_id'], 'option_id': 'no'}, 'reject')
    assert result['selected_option_id'] == 'no'
    body['payload']['option_id'] = 'yes'
    assert request(operator_server, '/gui/operator/commit', body, cookie=cookie, csrf=csrf)[0] == 403
    assert service.task_service.get_permission(permission['permission_id'])['selected_option_id'] == 'no'
