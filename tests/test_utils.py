from __future__ import annotations

from oraculum.utils import parse_ssh_directives
from oraculum.webapp import parse_csv


class TestParseSSHDirectives:
    """Pruebas de parse_ssh_directives."""

    def test_parses_simple_directives(self) -> None:
        text = "PermitRootLogin no\nPasswordAuthentication no\n"
        result = parse_ssh_directives(text)
        assert result == {
            "permitrootlogin": "no",
            "passwordauthentication": "no",
        }

    def test_skips_comments(self) -> None:
        text = "# This is a comment\nPermitRootLogin yes\n"
        result = parse_ssh_directives(text)
        assert result == {"permitrootlogin": "yes"}

    def test_strips_inline_comments(self) -> None:
        text = "PermitRootLogin no # be safe\n"
        result = parse_ssh_directives(text)
        assert result == {"permitrootlogin": "no"}

    def test_handles_multiword_values(self) -> None:
        text = "Ciphers aes256-ctr aes128-ctr\n"
        result = parse_ssh_directives(text)
        assert result == {"ciphers": "aes256-ctr aes128-ctr"}

    def test_handles_empty_text(self) -> None:
        assert parse_ssh_directives("") == {}

    def test_handles_only_comments(self) -> None:
        assert parse_ssh_directives("# comment only\n# another\n") == {}

    def test_handles_blank_lines(self) -> None:
        text = "\n\nPermitRootLogin yes\n\n"
        result = parse_ssh_directives(text)
        assert result == {"permitrootlogin": "yes"}


class TestParseCSV:
    """Pruebas de parse_csv (de webapp.py, importado para testing)."""

    def test_parses_simple_csv(self) -> None:
        assert parse_csv("a,b,c") == ["a", "b", "c"]

    def test_trims_whitespace(self) -> None:
        assert parse_csv(" a , b , c ") == ["a", "b", "c"]

    def test_filters_empty_items(self) -> None:
        assert parse_csv("a,,b") == ["a", "b"]

    def test_returns_none_for_none(self) -> None:
        assert parse_csv(None) is None

    def test_returns_none_for_empty_string(self) -> None:
        assert parse_csv("") is None

    def test_returns_none_for_whitespace_only(self) -> None:
        assert parse_csv("   ,   ") is None
