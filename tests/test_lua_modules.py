"""Modules Lua dans un Rspamd simulé (tests/lua/modules_test.lua) : bornes des demandes, budget de temps."""
import shutil
import subprocess

import pytest

from conftest import ROOT
from sections import threats

LUA = shutil.which("lua5.1") or shutil.which("luajit")


def test_delays_are_nested():
    """Rspamd rend sa réponse avant que le proxy, puis Postfix (300 s), n'abandonnent ; dépassé, le délai diffère le message au lieu de le livrer."""
    import spambuntu_mail as mailcfg
    proxy = threats.render(threats.validate({}), None).files[threats.PROXY].text
    assert threats.TASK_TIMEOUT + 20 <= threats.PROXY_TIMEOUT < 280 and f"upstream \"local\" {{\n  timeout = {threats.PROXY_TIMEOUT}s;" in proxy
    assert "soft_reject_on_timeout = true;" in mailcfg.render(mailcfg.validate({}))["files"]["rspamd-options.inc"]


@pytest.mark.skipif(not LUA, reason="lua5.1 absent")
def test_modules():
    res = subprocess.run([LUA, str(ROOT / "tests/lua/modules_test.lua"), str(ROOT / "appliance"), str(threats.TASK_TIMEOUT)], capture_output=True, text=True, timeout=60, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
