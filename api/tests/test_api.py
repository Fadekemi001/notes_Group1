from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import pytest
from api.main import create_app


def test_vercel_requires_persistent_database(monkeypatch):
    monkeypatch.setenv('VERCEL', '1')
    monkeypatch.delenv('NOTES_DATABASE_URL', raising=False)
    monkeypatch.delenv('DATABASE_URL', raising=False)
    with pytest.raises(RuntimeError, match='persistent PostgreSQL'):
        create_app(encryption_key=Fernet.generate_key().decode())


def test_auth_encryption_and_owner_isolation(tmp_path):
    database = tmp_path / 'test.db'
    app = create_app(database, Fernet.generate_key().decode())
    client = TestClient(app)
    def register(email):
        response = client.post('/api/auth/register', json={'email': email, 'password': 'VeryStrongPassword123!'})
        assert response.status_code == 201, response.text
        return {'Authorization': 'Bearer ' + response.json()['token']}
    alice = register('alice@example.com')
    bob = register('bob@example.com')
    bad = client.post('/api/auth/login', json={'email': 'alice@example.com', 'password': 'badpassword123'})
    assert bad.status_code == 401
    result = client.post('/api/notes', headers=alice, json={'title': 'Secret plan', 'body': 'Private text'})
    assert result.status_code == 201, result.text
    note_id = result.json()['id']
    assert client.get('/api/notes', headers=alice).json()[0]['body'] == 'Private text'
    assert client.get('/api/notes/search', params={'q': 'PRIVATE'}, headers=alice).json()[0]['id'] == note_id
    assert client.get('/api/notes/search', params={'q': 'PRIVATE'}, headers=bob).json() == []
    assert client.get('/api/notes/search', params={'q': '   '}, headers=alice).status_code == 422
    summary = client.get('/api/notes/summary', headers=alice).json()
    assert summary == {
        'note_count': 1,
        'total_characters': len('Secret plan') + len('Private text'),
        'latest_updated_at': result.json()['updated_at'],
    }
    assert client.get('/api/notes/summary', headers=bob).json()['note_count'] == 0
    assert client.get('/api/notes', headers=bob).json() == []
    assert client.get(f'/api/notes/{note_id}', headers=bob).status_code == 404
    assert client.put(f'/api/notes/{note_id}', headers=bob, json={'title':'Oops', 'body':''}).status_code == 404
    assert client.delete(f'/api/notes/{note_id}', headers=bob).status_code == 404
    assert b'Private text' not in database.read_bytes()
    assert b'Secret plan' not in database.read_bytes()
    assert client.put(f'/api/notes/{note_id}', headers=alice, json={'title':'Changed', 'body':'Updated'}).status_code == 200
    assert client.delete(f'/api/notes/{note_id}', headers=alice).status_code == 204
    assert client.get('/api/notes', headers=alice).json() == []
    assert client.get('/api/notes/summary', headers=alice).json()['note_count'] == 0
    assert client.post('/api/auth/logout', headers=alice).status_code == 204
    assert client.get('/api/notes', headers=alice).status_code == 401
    assert client.get('/api/health').json() == {'status': 'ok'}
    assert client.get('/api/openapi.json').status_code == 200
    assert 'https://cdn.jsdelivr.net' in client.get('/api/docs').headers['content-security-policy']
    assert client.get('/api/notes').status_code == 401
