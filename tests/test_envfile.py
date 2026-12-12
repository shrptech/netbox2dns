import logging
import os

import pytest

from envfile import EnvFileError, load_env_file, parse_env_file


def write(tmp_path, text, mode=0o600):
    path = tmp_path / ".env"
    path.write_text(text)
    os.chmod(path, mode)
    return path


def test_parses_supported_syntax(tmp_path):
    path = write(
        tmp_path,
        "# comment\n"
        "\n"
        "PLAIN=abc123\n"
        "export EXPORTED=yes\n"
        'DOUBLE="with spaces # not a comment"\n'
        "SINGLE='$NOT_EXPANDED'\n"
        "TRAILING=value # comment\n"
        "EMPTY=\n"
        "  SPACED = padded  \n",
    )
    assert parse_env_file(path) == {
        "PLAIN": "abc123",
        "EXPORTED": "yes",
        "DOUBLE": "with spaces # not a comment",
        "SINGLE": "$NOT_EXPANDED",
        "TRAILING": "value",
        "EMPTY": "",
        "SPACED": "padded",
    }


def test_real_environment_wins(tmp_path):
    path = write(tmp_path, "NETBOX_TOKEN=from-file\nPDNS_API_KEY=from-file\n")
    environ = {"NETBOX_TOKEN": "from-env"}
    assert load_env_file(path, environ) == 1
    assert environ == {"NETBOX_TOKEN": "from-env", "PDNS_API_KEY": "from-file"}


@pytest.mark.parametrize("line", ["NOT A VARIABLE", "1BAD=x", "=value"])
def test_bad_lines_report_line_number(tmp_path, line):
    path = write(tmp_path, f"OK=1\n{line}\n")
    with pytest.raises(EnvFileError, match=r":2: expected KEY=value"):
        parse_env_file(path)


def test_missing_file_is_an_error(tmp_path):
    with pytest.raises(EnvFileError, match="cannot read"):
        load_env_file(tmp_path / "nope", {})


def test_warns_when_readable_by_others(tmp_path, caplog):
    path = write(tmp_path, "A=1\n", mode=0o644)
    with caplog.at_level(logging.WARNING, logger="netbox2dns"):
        load_env_file(path, {})
    assert "chmod 600" in caplog.text

    caplog.clear()
    os.chmod(path, 0o600)
    with caplog.at_level(logging.WARNING, logger="netbox2dns"):
        load_env_file(path, {})
    assert caplog.text == ""


def test_quoted_value_with_trailing_comment(tmp_path):
    path = write(tmp_path, 'TOKEN="abc" # the token\nOTHER=\'x y\'   \n')
    assert parse_env_file(path) == {"TOKEN": "abc", "OTHER": "x y"}


@pytest.mark.parametrize(
    "line, message",
    [('TOKEN="abc', "unterminated quote"), ('TOKEN="abc"def', "unexpected text after the closing quote")],
)
def test_bad_quoting_is_an_error(tmp_path, line, message):
    with pytest.raises(EnvFileError, match=message):
        parse_env_file(write(tmp_path, line + "\n"))
