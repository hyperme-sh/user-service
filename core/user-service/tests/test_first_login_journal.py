"""Offline filesystem contracts for the private first-login journal."""

import pytest

from historical_fixtures.first_login_fixture import open_journal_directory, read_private, write_new


def test_journal_opens_relative_to_a_real_private_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path.resolve())
    (tmp_path / 'journal').mkdir(mode=0o700)
    value = {'binding': {'generation': 'test'}}

    with open_journal_directory('journal/original.json') as journal:
        assert read_private(journal) is None
        write_new(journal, value)
        assert read_private(journal) == value


def test_journal_requires_real_directory_components(tmp_path):
    workspace = tmp_path.resolve()
    private = workspace / 'real' / 'journal'
    private.mkdir(mode=0o700, parents=True)
    alias = workspace / 'alias'
    alias.symlink_to(private.parent, target_is_directory=True)

    with pytest.raises(OSError), open_journal_directory(alias / 'journal' / 'original.json'):
        pytest.fail('the journal followed a directory link')
    with pytest.raises(ValueError, match='parent traversal'), open_journal_directory(
        private / '..' / 'journal' / 'original.json',
    ):
        pytest.fail('the journal accepted parent traversal')
