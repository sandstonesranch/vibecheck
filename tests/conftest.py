"""Shared fixtures: a deliberately vibe-coded app, and a careful one."""

from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.fixture()
def vibed_app(tmp_path: Path) -> Path:
    """A generated-looking app with every signal the scanner looks for."""
    root = tmp_path / "vibed"
    (root / "src" / "components").mkdir(parents=True)
    (root / "supabase" / "migrations").mkdir(parents=True)
    (root / "public").mkdir()

    (root / "package.json").write_text(json.dumps({
        "name": "my-saas-app",
        "dependencies": {
            "react": "^18.2.0",
            "next": "14.1.0",
            "@supabase/supabase-js": "^2.39.0",
            "tailwindcss": "^3.4.1",
            "lovable-tagger": "^1.0.0",
        },
        "scripts": {"dev": "next dev"},
    }))
    # No lockfile, no tests, agent artefacts present.
    (root / ".cursorrules").write_text("You are an expert React developer.\n")
    (root / "CLAUDE.md").write_text("# Project notes\nBuild a SaaS dashboard.\n")
    (root / "public" / "vite.svg").write_text("<svg/>")

    (root / "src" / "App.tsx").write_text("""
import { createClient } from '@supabase/supabase-js'

const supabase = createClient(
  'https://abcdefghijklm.supabase.co',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.abcdefghijklmnop'
)

const mockUsers = [
  { id: 1, name: 'Jane Doe', email: 'example@example.com' },
  { id: 2, name: 'John Smith', email: 'example@example.com' },
]

export default function App() {
  // TODO: wire this up to the real API
  const handleSubmit = async (e) => { }
  const handleDelete = (id) => {
    // TODO: implement deletion
  }
  function exportReport() {
    throw new Error('Not implemented')
  }
  return (
    <div className="min-h-screen bg-gray-50 flex flex-col items-center justify-center p-8">
      <div className="w-full max-w-4xl mx-auto px-4 py-8 bg-white rounded-lg shadow-md border border-gray-200">
        <div className="flex items-center justify-between mb-6 pb-4 border-b border-gray-100">
          <div className="text-2xl font-bold tracking-tight text-gray-900">Your Company Name</div>
          <div className="flex gap-2 items-center justify-end">
            <a href="#">Pricing</a>
            <a href="#">About</a>
            <a href="#">Docs</a>
            <a href="javascript:void(0)">Contact</a>
          </div>
        </div>
        <div className="grid grid-cols-3 gap-4 mt-4 mb-4 px-2 py-2 w-full">
          <div className="p-4 bg-gray-100 rounded-lg shadow-sm border border-gray-200 flex flex-col gap-2">Lorem ipsum dolor sit amet</div>
          <div className="p-4 bg-gray-100 rounded-lg shadow-sm border border-gray-200 flex flex-col gap-2">Analytics coming soon</div>
          <div className="p-4 bg-gray-100 rounded-lg shadow-sm border border-gray-200 flex flex-col gap-2">+1 (555) 123-4567</div>
        </div>
        <div className="mt-8 flex flex-col gap-4 w-full max-w-2xl mx-auto px-6 py-4">
          <div className="text-sm font-medium text-gray-500 tracking-wide uppercase mb-2">Recent</div>
          <div className="flex items-center justify-between p-3 bg-white rounded border border-gray-100 hover:shadow-md transition">
            <div className="flex items-center gap-3 text-gray-700 font-normal">Row one</div>
            <div className="text-xs text-gray-400 font-light tracking-tight">now</div>
          </div>
          <div className="flex items-center justify-between p-3 bg-white rounded border border-gray-100 hover:shadow-md transition">
            <div className="flex items-center gap-3 text-gray-700 font-normal">Row two</div>
            <div className="text-xs text-gray-400 font-light tracking-tight">now</div>
          </div>
        </div>
        <button onClick={handleSubmit}>Save</button>
      </div>
    </div>
  )
}
""")

    (root / "src" / "config.ts").write_text(
        'export const STRIPE_KEY = "sk_live_51H8xQ2KpLmNvRtYuIoP"\n'
    )

    (root / "supabase" / "migrations" / "001_init.sql").write_text("""
create table public.profiles (
  id uuid primary key,
  email text,
  full_name text
);

create table public.payments (
  id uuid primary key,
  user_id uuid,
  amount integer
);

create table public.audit_log (
  id uuid primary key,
  event text
);

alter table public.audit_log enable row level security;
""")
    return root


@pytest.fixture()
def careful_app(tmp_path: Path) -> Path:
    """A hand-built project: lockfile, tests, licence, semantic markup, RLS."""
    root = tmp_path / "careful"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "db").mkdir()

    (root / "package.json").write_text(json.dumps({
        "name": "careful-app",
        "license": "MIT",
        "author": "Jane Developer <jane@example.com>",
        "dependencies": {"react": "^18.2.0"},
    }))
    (root / "package-lock.json").write_text('{"lockfileVersion":3}')
    (root / "LICENSE").write_text("MIT License\n")
    (root / "tests" / "app.test.ts").write_text("it('renders', () => {})\n")
    (root / "src" / "App.tsx").write_text("""
export default function App() {
  return (
    <main>
      <header><h1>Inventory</h1></header>
      <nav><a href="/items">Items</a><a href="/reports">Reports</a></nav>
      <section>
        <ul><li>First</li><li>Second</li></ul>
        <form><label htmlFor="q">Search</label><input id="q" /></form>
      </section>
      <footer>&copy; 2026 Careful Software Ltd</footer>
    </main>
  )
}
""")
    (root / "db" / "schema.sql").write_text("""
create table public.items (id uuid primary key, name text);
alter table public.items enable row level security;
""")
    return root
