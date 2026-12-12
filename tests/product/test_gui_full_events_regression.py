import sqlite3
import os
import gc

import pytest

from agent_mesh.gui_viewmodel import MeshGuiObserverReader, PaginationError
from agent_mesh.task_store import TaskBook
from agent_mesh.file_leases import FileLeaseTable
from agent_mesh.memory_store import ProvenanceMemoryStore


def test_v3_filtered_cursor_is_lossless_and_scoped(tmp_path):
    db = tmp_path / 'tasks.sqlite3'
    TaskBook(db)
    base = 2**53 + 1
    with sqlite3.connect(db) as conn:
        for index, producer in enumerate(['skip', 'wanted', 'wanted']):
            conn.execute(
                'INSERT INTO events(id,event_id,seq,task_id,kind,producer,provenance,payload_json,created_at) '
                'VALUES(?,?,?,?,?,?,?,?,?)',
                (base + index, f'e{index}', 1, f't{index}', 'progress', producer,
                 'client_executed', '{}', 1.0),
            )
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    first = reader.read_events_page(after_id=str(base - 1), producer='wanted',
                                    provenance='client_executed', kind='progress', limit=1)
    assert first['has_more'] is True
    assert first['next_after_id'] == str(base + 1)
    event = first['events'][0]
    assert event['id'] == str(base + 1)
    assert event['seq'] == '1'
    assert event['producer'] == 'wanted'
    assert event['schema_version'] == 1
    assert event['event_scope'] == {'type': 'task', 'task_id': 't1'}
    second = reader.read_events_page(after_id=first['next_after_id'], producer='wanted', limit=1)
    assert second['events'][0]['id'] == str(base + 2)
    assert second['events'][0]['seq'] == '1'
    assert second['has_more'] is False


def test_v3_pages_do_not_drop_equal_task_sequences_or_mutate_database(tmp_path):
    db = tmp_path / 'tasks.sqlite3'
    TaskBook(db)
    with sqlite3.connect(db) as conn:
        for index in range(123):
            conn.execute(
                'INSERT INTO events(event_id,seq,task_id,kind,producer,provenance,payload_json,created_at) '
                'VALUES(?,?,?,?,?,?,?,?)',
                (f'e{index}', 1, f't{index}', 'progress', 'producer',
                 'guardian_observed', '{}', 1.0),
            )
    before = db.read_bytes()
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    cursor = '0'
    seen = []
    while True:
        page = reader.read_events_page(after_id=cursor, limit=17)
        seen.extend(item['id'] for item in page['events'])
        cursor = page['next_after_id']
        if not page['has_more']:
            break
    assert seen == [str(i) for i in range(1, 124)]
    assert db.read_bytes() == before
    assert reader.read_events_page(after_id=cursor)['events'] == []


@pytest.mark.parametrize('filename,capability,method', [
    ('file_leases.sqlite3', 'fenced_leases', 'read_leases_page'),
    ('memory_store.sqlite3', 'provenance_memory', 'read_memory_summary'),
])
def test_capability_matches_incompatible_source(tmp_path, filename, capability, method):
    with sqlite3.connect(tmp_path / filename) as conn:
        conn.execute('CREATE TABLE wrong_schema (x)')
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    actual = getattr(reader, method)(limit=1)
    advertised = reader._build_capabilities({})[capability]
    assert advertised['availability'] == actual['availability'] == 'incompatible_schema'
    assert advertised['supported'] is actual['supported'] is False


@pytest.mark.parametrize('filename,capability,factory', [
    ('file_leases.sqlite3', 'fenced_leases', FileLeaseTable),
    ('memory_store.sqlite3', 'provenance_memory', ProvenanceMemoryStore),
])
def test_capability_distinguishes_missing_corrupt_and_valid_empty(tmp_path, filename, capability, factory):
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    path = tmp_path / filename
    assert reader._build_capabilities({})[capability]['availability'] == 'unavailable'
    path.write_bytes(b'not a sqlite database')
    assert reader._build_capabilities({})[capability]['availability'] == 'error'
    path.unlink()
    factory(path)
    result = reader._build_capabilities({})[capability]
    assert result['supported'] is True
    assert result['availability'] == 'empty'


def test_cursor_outside_sqlite_int64_is_rejected_before_query(tmp_path):
    TaskBook(tmp_path / 'tasks.sqlite3')
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    with pytest.raises(PaginationError):
        reader.read_events_page(after_id=str(2**63))


def test_large_legacy_sequence_is_lossless(tmp_path):
    with sqlite3.connect(tmp_path / 'tasks.sqlite3') as conn:
        conn.executescript('''
            CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO schema_meta VALUES('schema_version','2');
            CREATE TABLE tasks(id TEXT PRIMARY KEY, record TEXT);
            CREATE TABLE events(sequence INTEGER PRIMARY KEY, event_id TEXT, task_id TEXT,
              session_id TEXT, kind TEXT, provenance TEXT, created_at REAL, payload TEXT);
        ''')
        conn.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?,?)',
                     (2**53 + 1, 'wide', 'task', None, 'progress', 'agent_reported', 1.0, '{}'))
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    page = reader.read_events_page()
    assert page['events'][0]['sequence'] == str(2**53 + 1)
    assert page['next_cursor'] == str(2**53 + 1)


def test_source_id_stable_on_insert_changes_on_database_replacement(tmp_path):
    db = tmp_path / 'tasks.sqlite3'
    TaskBook(db)
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    first = reader.read_events_page()
    source_id = first['source_id']
    assert source_id
    with sqlite3.connect(db) as conn:
        conn.execute(
            'INSERT INTO events(event_id,seq,task_id,kind,producer,provenance,payload_json,created_at) '
            'VALUES(?,?,?,?,?,?,?,?)',
            ('old', 1, 'same-task', 'progress', 'producer', 'agent_reported', '{}', 1.0),
        )
    conn.close()
    assert reader.read_events_page()['source_id'] == source_id
    replacement = tmp_path / 'replacement.sqlite3'
    TaskBook(replacement)
    # sqlite connection context managers commit but do not close; release the
    # production fixture constructor's unreferenced handles before NTFS replace.
    gc.collect()
    os.replace(replacement, db)
    page = reader.read_events_page(after_id=str(2**53 + 1))
    assert page['events'] == []
    assert page['source_id'] != source_id


def test_missing_event_source_has_explicit_null_source_id(tmp_path):
    reader = MeshGuiObserverReader(state_dir=tmp_path, workspace=tmp_path)
    assert reader.read_events_page()['source_id'] is None
