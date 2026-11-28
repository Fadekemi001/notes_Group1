'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';

async function request(path, token, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      ...options,
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...options.headers,
      },
    });
  } catch {
    throw new Error('Could not reach the API. Check that the backend is running.');
  }

  const data = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(typeof data?.detail === 'string' ? data.detail : 'The request failed.');
  }
  return data;
}

export default function Home() {
  const [token, setToken] = useState(null);
  const [authMode, setAuthMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [notes, setNotes] = useState([]);
  const [summary, setSummary] = useState({ note_count: 0, total_characters: 0 });
  const [selectedId, setSelectedId] = useState(null);
  const [title, setTitle] = useState('');
  const [body, setBody] = useState('');
  const [query, setQuery] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setToken(window.sessionStorage.getItem('vault_token'));
  }, []);

  const refresh = useCallback(async (activeToken) => {
    const [nextNotes, nextSummary] = await Promise.all([
      request('/api/notes', activeToken),
      request('/api/notes/summary', activeToken),
    ]);
    setNotes(nextNotes);
    setSummary(nextSummary);
  }, []);

  useEffect(() => {
    if (!token) return;
    refresh(token).catch((error) => {
      setMessage(error.message);
      if (error.message.includes('session')) signOut();
    });
  // signOut is stable and refresh changes only when its definition changes.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, refresh]);

  const visibleNotes = useMemo(() => {
    if (!query.trim()) return notes;
    return notes.filter((note) =>
      `${note.title}\n${note.body}`.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase()),
    );
  }, [notes, query]);

  async function signOut() {
    if (token) {
      try {
        await request('/api/auth/logout', token, { method: 'POST' });
      } catch (error) {
        setMessage(`Signed out on this device; server logout failed: ${error.message}`);
      }
    }
    window.sessionStorage.removeItem('vault_token');
    setToken(null);
    setNotes([]);
    setSummary({ note_count: 0, total_characters: 0 });
    resetEditor();
  }

  function resetEditor() {
    setSelectedId(null);
    setTitle('');
    setBody('');
  }

  async function submitAuth(event) {
    event.preventDefault();
    setBusy(true);
    setMessage('');
    try {
      const result = await request(`/api/auth/${authMode === 'register' ? 'register' : 'login'}`, null, {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      window.sessionStorage.setItem('vault_token', result.token);
      setPassword('');
      setToken(result.token);
      setMessage(authMode === 'register' ? 'Your vault is ready.' : 'Welcome back.');
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function saveNote(event) {
    event.preventDefault();
    if (!token) return;
    setBusy(true);
    setMessage('');
    try {
      const editing = selectedId !== null;
      const saved = await request(editing ? `/api/notes/${selectedId}` : '/api/notes', token, {
        method: editing ? 'PUT' : 'POST',
        body: JSON.stringify({ title, body }),
      });
      await refresh(token);
      setSelectedId(saved.id);
      setTitle(saved.title);
      setBody(saved.body);
      setMessage('Note saved securely.');
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function deleteNote() {
    if (!token || selectedId === null || !window.confirm('Delete this note permanently?')) return;
    setBusy(true);
    try {
      await request(`/api/notes/${selectedId}`, token, { method: 'DELETE' });
      resetEditor();
      await refresh(token);
      setMessage('Note deleted.');
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function searchNotes(event) {
    event.preventDefault();
    if (!token || !query.trim()) return;
    setBusy(true);
    setMessage('');
    try {
      const results = await request(`/api/notes/search?q=${encodeURIComponent(query.trim())}`, token);
      setNotes(results);
      setMessage(`${results.length} matching note${results.length === 1 ? '' : 's'}.`);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function clearSearch() {
    setQuery('');
    if (!token) return;
    try {
      await refresh(token);
    } catch (error) {
      setMessage(error.message);
    }
  }

  if (!token) {
    return (
      <main className="auth-page">
        <section className="auth-card">
          <Brand />
          <p className="eyebrow">YOUR PRIVATE SPACE</p>
          <h1>{authMode === 'register' ? 'Create your vault' : 'Welcome back'}</h1>
          <p className="muted">Your notes are encrypted before they reach the database.</p>
          <form onSubmit={submitAuth}>
            <label htmlFor="email">Email</label>
            <input id="email" type="email" autoComplete="email" maxLength={254} required value={email} onChange={(event) => setEmail(event.target.value)} />
            <label htmlFor="password">Password</label>
            <input id="password" type="password" autoComplete={authMode === 'register' ? 'new-password' : 'current-password'} minLength={12} maxLength={128} required value={password} onChange={(event) => setPassword(event.target.value)} />
            <button className="primary full" disabled={busy}>{busy ? 'Please wait…' : authMode === 'register' ? 'Create account' : 'Sign in'}</button>
          </form>
          <button className="text-button" onClick={() => setAuthMode(authMode === 'login' ? 'register' : 'login')}>
            {authMode === 'login' ? 'New here? Create an account' : 'Already registered? Sign in'}
          </button>
          <p className="notice" role="status">{message}</p>
        </section>
      </main>
    );
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <Brand />
        <div className="top-actions">
          <span className="secure-label"><span className="status-dot" /> Encrypted vault</span>
          <button className="quiet-button" onClick={signOut}>Sign out</button>
        </div>
      </header>

      <section className="welcome">
        <div>
          <p className="eyebrow">YOUR PRIVATE SPACE</p>
          <h1>A clear mind starts here.</h1>
          <p className="muted">Capture thoughts, plans, and the little things worth remembering.</p>
        </div>
        <button className="primary" onClick={resetEditor}>＋ New note</button>
      </section>

      <section className="stats">
        <div className="stat-card"><span>Notes in your vault</span><strong>{summary.note_count}</strong></div>
        <div className="stat-card"><span>Characters saved</span><strong>{summary.total_characters.toLocaleString()}</strong></div>
        <div className="stat-card"><span>Encryption</span><strong className="encrypted">On · AES</strong></div>
      </section>

      <section className="workspace">
        <aside className="notes-panel">
          <div className="panel-heading"><div><p className="eyebrow">COLLECTION</p><h2>Your notes</h2></div><span className="count">{visibleNotes.length}</span></div>
          <form className="search-form" onSubmit={searchNotes}>
            <input aria-label="Search notes" placeholder="Search your notes…" maxLength={120} value={query} onChange={(event) => setQuery(event.target.value)} />
            {query && <button type="button" className="clear-search" onClick={clearSearch} aria-label="Clear search">×</button>}
          </form>
          <div className="notes-list">
            {visibleNotes.length === 0 ? <p className="empty">{query ? 'No matching notes.' : 'Nothing here yet. Create your first note.'}</p> : visibleNotes.map((note) => (
              <button key={note.id} className={`note-row ${selectedId === note.id ? 'selected' : ''}`} onClick={() => { setSelectedId(note.id); setTitle(note.title); setBody(note.body); }}>
                <strong>{note.title}</strong>
                <span>{note.body || 'No additional text'}</span>
                <time>{new Date(note.updated_at + 'Z').toLocaleDateString()}</time>
              </button>
            ))}
          </div>
          <p className="privacy-footnote">Only you can read your notes.</p>
        </aside>

        <section className="editor-panel">
          <div className="editor-top"><span className="editor-icon">✎</span><div><p className="eyebrow">{selectedId === null ? 'NEW THOUGHT' : 'NOTE EDITOR'}</p><h2>{selectedId === null ? 'Make it yours' : 'Edit your note'}</h2></div></div>
          <form onSubmit={saveNote}>
            <label htmlFor="note-title">Title</label>
            <input id="note-title" className="title-input" placeholder="Give this note a name" required maxLength={120} value={title} onChange={(event) => setTitle(event.target.value)} />
            <label htmlFor="note-body">Your note</label>
            <textarea id="note-body" placeholder="Start writing… this space is yours." rows={15} maxLength={10000} value={body} onChange={(event) => setBody(event.target.value)} />
            <div className="editor-footer"><span>{body.length.toLocaleString()} / 10,000</span><div className="editor-buttons">{selectedId !== null && <button type="button" className="delete-button" onClick={deleteNote} disabled={busy}>Delete</button>}<button className="primary" disabled={busy || !title.trim()}>{busy ? 'Saving…' : 'Save note'}</button></div></div>
          </form>
        </section>
      </section>
      <p className="notice app-notice" role="status">{message}</p>
      <footer><span>Vault Notes</span><span>Private by design · Powered by encrypted storage</span><a href="/api/docs" target="_blank" rel="noreferrer">API docs</a></footer>
    </main>
  );
}

function Brand() {
  return <a className="brand" href="/" aria-label="Vault Notes home"><span className="brand-mark">V</span><span>vault<span className="brand-light">notes</span></span></a>;
}
