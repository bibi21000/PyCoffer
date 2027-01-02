"""Tests for the takeout, recovery and password CSV imports"""
import io
import json
import zipfile

import pytest
import yaml

from pycoffer.config import Config
from pycoffer.main_lib import open_coffer


@pytest.fixture
def conf(tmp_path):
    path = tmp_path / 'pycoffer.yml'
    path.write_text(yaml.safe_dump(Config.generate('surv', type='survival',
        location=str(tmp_path / 'surv.coffer'))))
    path.chmod(0o600)
    with open_coffer(str(path), 'surv', 'wb') as ff:
        ff.write(b'init', 'init.data')
    return str(path)


def make_export(path, files):
    with zipfile.ZipFile(path, 'w') as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return str(path)


def test_takeout_keeps_plain_files(conf, tmp_path):
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, 'w') as zf:
        zf.writestr('me.vcf', 'BEGIN:VCARD')
    source = make_export(tmp_path / 'export.zip', {
        'Takeout/Mail/all.mbox': 'From me', 'Takeout/Calendar/me.ics': 'BEGIN:VCALENDAR',
        'Takeout/Drive/été/notes.vcf': 'a document', 'Takeout/other.json': '{}',
        'contacts.zip': nested.getvalue()})
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('takeout') as plg:
        lines = plg.import_export(source, 'google')
    assert 'skipped 1 file(s) of other categories' in lines
    with open_coffer(conf, 'surv', 'r') as ff:
        assert {m.name for m in ff.getmembers()} == {
            'init.data', 'google/mail/Takeout/Mail/all.mbox',
            'google/calendar/Takeout/Calendar/me.ics',
            'google/documents/Takeout/Drive/été/notes.vcf',
            'google/contacts/contacts/me.vcf'}
        assert ff.read('google/mail/Takeout/Mail/all.mbox') == b'From me'


@pytest.mark.parametrize('files, max_size', [
    ({'a.mbox': 'x' * 100}, 50), ({'../evil.ics': 'x'}, 1000)])
def test_takeout_refuses(conf, tmp_path, files, max_size):
    source = make_export(tmp_path / 'export.zip', files)
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('takeout') as plg, \
            pytest.raises(ValueError):
        plg.import_export(source, 'apple', max_size=max_size)


def test_recovery(conf):
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('recovery') as plg:
        plg.add('google', '1234 5678')
        with pytest.raises(ValueError):
            plg.add('../x', 'code')
    with open_coffer(conf, 'surv', 'r') as ff, ff.plugin('recovery') as plg:
        assert plg.services() == ['google']
        assert plg.get('google') == '1234 5678'


def test_apple_passwords_keep_both_accounts(conf, tmp_path):
    path = tmp_path / 'Passwords.csv'
    path.write_text('Title,URL,Username,Password,Notes,OTPAuth\n'
        'Site,https://s,alice,pw1,,otpauth://totp/a\n'
        'Site,https://s,bob,pw2,note,\n')
    with open_coffer(conf, 'surv', 'a') as ff, ff.plugin('password') as plg:
        plg.import_csv(str(path))
        plg.import_csv(str(path))
    with open_coffer(conf, 'surv', 'r') as ff:
        entries = json.loads(ff.read('.plugins/passwd.json'))
        with ff.plugin('password') as plg:
            assert plg.get(('apple', 'Site')).otp == 'otpauth://totp/a'
    assert sorted(e['password'] for e in entries) == ['pw1', 'pw2']
