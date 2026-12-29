# -*- coding: utf-8 -*-
"""体检自己的测试 —— 该抓的抓不抓得到、不该报的会不会乱报。

**为什么体检那几条最值得测**：一个漏报的体检比没有体检更危险 ——
它会让人以为已经查过了。所以这里专门种几个"该被抓住"的东西进去。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import preflight  # noqa: E402

# 默认不用 gitleaks：测的是本脚本自己的判据，结果不能随这台机器装没装它而变。
# 跟 gitleaks 配合的部分在文件末尾单独测。
os.environ['PREFLIGHT_GITLEAKS'] = 'off'



# ───────── 体检 ─────────

def test_抓得到密钥和公网地址():
    rep = preflight.Report()
    preflight.scan_text('x.py', 'KEY = "sk-abcdefghijklmnopqrst1234"', rep)  # preflight-ok 故意种的假货
    assert any('API key' in w for _, w in rep.bad)

    rep = preflight.Report()
    preflight.scan_text('x.md', '连 8.8.4.4 试试', rep)  # preflight-ok 故意种的假货
    assert any('公网地址' in w for _, w in rep.bad)


def test_抓得到写死的用户目录():
    """会暴露真名 —— 而且是那种自己完全看不见的暴露。"""
    rep = preflight.Report()
    preflight.scan_text('a.py', r'p = "C:\\Users\\zhangsan\\.ssh\\id_ed25519"', rep)  # preflight-ok 故意种的假货
    assert any('用户目录' in w for _, w in rep.bad)


def test_内网地址只提醒不阻断():
    """测试里写 10.0.0.1 是正常的。全都阻断的话，人很快就学会无视它。"""
    rep = preflight.Report()
    preflight.scan_text('t.py', "HOSTS = ['10.0.0.1', '192.168.1.5']", rep)  # preflight-ok 故意种的假货
    assert not rep.bad and len(rep.warn) == 2


def test_文档专用地址一个都不报():
    """RFC 5737 那三段就是留着写文档的，报它们纯属噪音。"""
    rep = preflight.Report()
    preflight.scan_text('README.md', '例：203.0.113.10 与 192.0.2.1', rep)  # preflight-ok 故意种的假货
    assert not rep.bad and not rep.warn


def test_版本号不当成IP():
    rep = preflight.Report()
    preflight.scan_text('a.md', '扩展版本 1.0.90.0，另一个 300.1.2.3', rep)  # preflight-ok 故意种的假货
    assert not rep.bad


def test_占位符没填要拦下():
    rep = preflight.Report()
    preflight.scan_text('README.md', '作者：<请填入你的名字>', rep)  # preflight-ok 故意种的假货
    assert any('占位符' in w for _, w in rep.bad)


# ───────── 豁免口：没有豁免口的检查，人只会学会无视它 ─────────

def test_行内标记能让这一行不被查():
    """故意种的假密钥要能豁免 —— 但**必须留痕**（标记就写在那一行上）。"""
    rep = preflight.Report()
    preflight.scan_text('t.py', 'k = "sk-abcdefghijklmnopqrst1234"  # preflight-ok',
                        rep)
    assert not rep.bad


def test_没有标记的那一行照样拦():
    """豁免只对写了标记的那一行生效。"""
    rep = preflight.Report()
    preflight.scan_text('t.py',
                        'a = "sk-aaaaaaaaaaaaaaaaaaaa1234"  # preflight-ok'
                        + chr(10) + 'b = "sk-zzzzzzzzzzzzzzzzzzzz9999"', rep)  # preflight-ok 这是判据表本身
    assert len(rep.bad) == 1


def test_skip清单能豁免整块目录():
    """模板目录里就该有占位符 —— 不给豁免口，这个工具连自己都过不了。"""
    pats = ['template/**', 'docs/samples/**']
    assert preflight.skipped('template/README.md', pats)
    assert preflight.skipped('template/skill/SKILL.md', pats)
    assert not preflight.skipped('tests/test_x.py', pats)


def test_skip清单从仓库根读得出来(tmp_path):
    """清单是留痕用的：豁免了什么，一眼看得见。"""
    (tmp_path / '.preflight.toml').write_text('skip = ["docs/samples/**"]', encoding='utf-8')
    assert preflight.load_skip(str(tmp_path)) == ['docs/samples/**']
    assert preflight.load_skip(str(tmp_path / 'nope')) == []


# ───────── 2026-12-01 外部审查（Gemini）复核后补的：每条都是当时实测漏掉的 ─────────

import subprocess  # noqa: E402

FAKE = 'Ab3' * 14   # 拼出来的假令牌（字母数字混着，像真的），源码里不出现完整的样子


def _scan(text):
    rep = preflight.Report()
    preflight.scan_text('x', text, rep)
    return rep


def _repo(tmp_path, files, *cfg):
    tmp_path.mkdir(parents=True, exist_ok=True)
    d = str(tmp_path)
    g = lambda *a: subprocess.run(['git', '-C', d, *a], capture_output=True, check=True)  # noqa: E731
    g('init', '-q')
    if cfg:
        g('config', *cfg)
    for name, data in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode('utf-8'))
    g('add', '-A')
    return d, g


def test_新格式密钥也抓得到():
    for prefix in ('sk-proj-', 'sk-svcacct-', 'sk-ant-api03-', 'gho_', 'ghs_', 'glpat-', 'sk_live_'):
        assert _scan(prefix + FAKE).bad, prefix
    assert _scan('ASIA' + 'B' * 16).bad
    assert _scan('-----BEGIN PGP PRIVATE KEY BLOCK-----').bad  # preflight-ok 故意种的假货
    assert _scan('postgresql://bob:' + 'hunter2x' + '@db.example.com/x').bad
    assert not _scan('postgresql://user:password@localhost/x').bad   # 示例密码不拦


def test_公网地址不会被白名单前缀或版字放过():
    for t in ['1.1.1.123', '8.8.8.88', '线上版服务器 47.95.123.45', '出版商接口：47.95.123.45',  # preflight-ok 故意种的假货
              '    vps_host = "47.95.123.45"', 'connect via 47.95.123.45',  # preflight-ok 故意种的假货
              '# Python 版本' + chr(10) + 'HOST = "47.95.123.45"',  # preflight-ok 故意种的假货
              '2408:8207:1800:1234::1', 'ec2-47-95-123-45.compute-1.amazonaws.com']:  # preflight-ok 故意种的假货
        assert _scan(t).bad, t
    for t in ['v1.0.90.0', '版本 1.0.90.0', 'Version: 10.0.19045.1', '2001:db8::1', '时间 2026:12:01',
              'x = a[1::2]', 'std::vector', '::1']:
        assert not _scan(t).bad, t


def test_各种系统的用户目录都抓得到():
    for t in [r'C:\Users\张三\Desktop', 'D:/Users/zhangsan/x', '/mnt/c/Users/zhangsan/x',  # preflight-ok 故意种的假货
              '/c/Users/zhangsan/x', '/home/zhangsan/x', '/Users/zhangsan/x']:  # preflight-ok 故意种的假货
        assert _scan(t).bad, t
    for t in ['Put it in C:/Users/user directory on Windows', r'C:\Users\<你>\x',  # preflight-ok 故意种的假货
              '/home/runner/work', 'GET /api/Users/list', r'C:\Users\%USERNAME%']:  # preflight-ok 故意种的假货
        assert not _scan(t).bad, t


def test_preflight_ok只认注释里的():
    assert not _scan('k = "sk-' + FAKE + '"  # preflight-ok').bad
    assert _scan('别把 sk-' + FAKE + ' 提交上去，除非写了 preflight-ok 标记').bad


def test_skip清单写错了要阻断而不是全放过(tmp_path):
    d, _ = _repo(tmp_path, {'.preflight.toml': 'skip = "template/**"', 'a.py': 'k="sk-' + FAKE + '"'})
    bad = preflight.check_repo(d).bad
    assert any(w == '.preflight.toml' for w, _ in bad)
    assert any('API key' in m for _, m in bad)


def test_单星号不跨层():
    assert preflight.skipped('docs/a.md', ['docs/*'])
    assert not preflight.skipped('docs/sub/secret.py', ['docs/*'])
    assert preflight.skipped('docs/sub/secret.py', ['docs/**'])
    assert preflight.skipped('docs/sub/secret.py', ['docs/'])


def test_中文文件名在git默认配置下也查(tmp_path):
    d, _ = _repo(tmp_path, {'部署说明.md': 'k=sk-' + FAKE}, 'core.quotepath', 'true')
    assert any(w == '部署说明.md' for w, _ in preflight.check_repo(d).bad)


def test_UTF16文件也查(tmp_path):
    d, _ = _repo(tmp_path, {'deploy.ps1': ('k=sk-' + FAKE).encode('utf-16')})
    assert any(w == 'deploy.ps1' for w, _ in preflight.check_repo(d).bad)


def test_暂存区里的密钥磁盘上删了也拦(tmp_path):
    d, _ = _repo(tmp_path, {'app.py': 'k=sk-' + FAKE})
    (tmp_path / 'app.py').write_text('', encoding='utf-8')
    assert any(w == 'app.py' for w, _ in preflight.check_repo(d).bad)


def test_进了版本库的密钥文件要拦(tmp_path):
    d, _ = _repo(tmp_path, {'.env': 'X=1', '.env.example': 'X=', 'certs/server.pem': 'x'})
    bad = [w for w, _ in preflight.check_repo(d).bad]
    assert '.env' in bad and 'certs/server.pem' in bad and '.env.example' not in bad


def test_LICENSE的网址不算占位符_方括号算(tmp_path):
    base = {'README.md': 'install'}
    d, _ = _repo(tmp_path / 'a', {**base, 'LICENSE': 'Apache <http://www.apache.org/licenses/>'})
    assert not preflight.check_repo(d).bad
    d, _ = _repo(tmp_path / 'b', {**base, 'LICENSE.md': 'Copyright (c) [year] [fullname]'})
    assert any(w == 'LICENSE.md' for w, _ in preflight.check_repo(d).bad)


def test_命令行退出码(tmp_path, capsys):
    """文献平台的提交前钩子靠它。没给目录、拼错参数都不能当成「通过」。"""
    d, _ = _repo(tmp_path, {'README.md': 'install', 'LICENSE': 'MIT 2026 X'})
    assert preflight.main([d]) == 0
    assert preflight.main([]) == 2
    assert preflight.main(['--tests']) == 2
    assert preflight.main([d, '--test']) == 2
    assert preflight.main(['--help']) == 0
    (tmp_path / 'a.py').write_text('k="sk-' + FAKE + '"', encoding='utf-8')
    subprocess.run(['git', '-C', d, 'add', '-A'], check=True)
    assert preflight.main([d]) == 1
    assert '[阻断]' in capsys.readouterr().out


def test_install拼错参数不写盘(monkeypatch, tmp_path):
    import install
    monkeypatch.setattr(install, 'DEST_DIR', str(tmp_path / 'skills'))
    monkeypatch.setattr(install, 'DEST', str(tmp_path / 'skills' / 'SKILL.md'))
    for argv in (['--chek'], ['--help']):
        monkeypatch.setattr(sys, 'argv', ['install.py', *argv])
        install.main()
    assert not (tmp_path / 'skills').exists()


# ───────── 2026-12-01 第 2 轮审查复核后补的 ─────────

def test_网址和命令行参数不算注释():
    k = 'sk-proj-' + FAKE
    assert _scan('跑 --tests 时若含 ' + k + ' 别乱标 preflight-ok').bad
    assert _scan('详见 https://example.com 中 ' + k + ' 的 preflight-ok 说明').bad
    assert not _scan('k = "' + k + '"  -- preflight-ok').bad


def test_数据库地址的驱动名和空用户名():
    pw = 'Sup3rS3cret' + 'Pwd'
    for t in ['redis://:' + pw + '@h:6379/0', 'postgresql+asyncpg://admin:' + pw + '@h/p',
              'mysql+pymysql://root:' + pw + '@h/p', 'mongodb+srv://u:' + pw + '@h/p']:
        assert _scan(t).bad, t


def test_大写盘符的WSL和GitBash路径():
    assert _scan('/C/Users/zhangsan/x').bad  # preflight-ok 故意种的假货
    assert _scan('/mnt/C/Users/zhangsan/x').bad  # preflight-ok 故意种的假货


def test_英文类名和中文标点不误报():
    for t in ['className = "sk-loading-indicator-wrapper"', 'model_id = "sk-learn-logistic-regression-v2"',
              '默认放在 C:/Users/user，不用改', 'task-0123456789abcdefgh']:
        assert not _scan(t).bad, t


def test_CRLF文件不扫两遍(tmp_path):
    d, _ = _repo(tmp_path, {'a.py': 'x = 1\r\ny = 2  # preflight-ok\r\n'}, 'core.autocrlf', 'true')
    assert preflight.check_repo(d).muted == 1


def test_二进制文件不当文本扫(tmp_path):
    d, _ = _repo(tmp_path, {'data.bin': b'\x00\x01 a@b.com 47.95.123.45 \x00'})  # preflight-ok 故意种的假货
    rep = preflight.check_repo(d)
    assert not [w for w, _ in rep.bad + rep.warn if w == 'data.bin']


def test_空LICENSE要拦_暂存区里没填也要拦(tmp_path):
    d, _ = _repo(tmp_path / 'a', {'README.md': 'install', 'LICENSE': ''})
    assert any(w == 'LICENSE' for w, _ in preflight.check_repo(d).bad)
    d, _ = _repo(tmp_path / 'b', {'README.md': 'install', 'LICENSE': 'Copyright (c) [year] [fullname]'})
    (tmp_path / 'b' / 'LICENSE').write_text('MIT 2026 X', encoding='utf-8')   # 磁盘上填了，但没 git add
    assert any(w == 'LICENSE' for w, _ in preflight.check_repo(d).bad)


# ───────── --history：删掉的东西还在历史里 ─────────

def test_历史里删掉的密钥和env也查得到(tmp_path, capsys):
    d, g = _repo(tmp_path, {'README.md': 'install', 'LICENSE': 'MIT 2026 X',
                            'app.py': 'k = "sk-' + FAKE + '"', '.env': 'X=1'})
    g('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'one')
    (tmp_path / 'app.py').write_text('k = None', encoding='utf-8')
    g('rm', '-q', '--cached', '.env')
    (tmp_path / '.env').unlink()
    g('add', '-A')
    g('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'two')
    assert preflight.main([d]) == 0                      # 现在的文件是干净的
    assert preflight.main([d, '--history']) == 1         # 历史里还在
    out = capsys.readouterr().out
    assert '历史 app.py' in out and '历史 .env' in out and 't@example.com' in out


def test_不上公网的地址只提醒():
    for t in ['100.85.1.2', '100.64.0.0', '169.254.1.1', '1.2.3.4']:
        assert not _scan(t).bad, t
    assert not _scan(r'C:\Users\Administrator\x').bad
    assert not _scan('/home/node/app').bad


# ───────── gitleaks：查密钥交给它 ─────────
import shutil  # noqa: E402
import pytest  # noqa: E402


def _fake_leaks(monkeypatch, answer):
    """假装装了 gitleaks：answer(参数列表) 返回它会报的发现；返回 None 表示它没跑成。"""
    calls = []
    monkeypatch.setattr(preflight, 'gitleaks_path', lambda: 'gitleaks')

    def run(exe, args, cwd=None):
        calls.append(args)
        return answer(args)
    monkeypatch.setattr(preflight, '_run_gitleaks', run)
    return calls


def _base(tmp_path, extra):
    files = {'README.md': 'install / usage', 'LICENSE': 'MIT 2026 X'}
    files.update(extra)
    return _repo(tmp_path, files)


def test_装了gitleaks就由它报密钥_内置规则不再报(tmp_path, monkeypatch):
    d, _ = _base(tmp_path, {'app.py': 'x = 1' + chr(10) + 'k = "sk-' + FAKE + '"'})

    def answer(args):
        tmp = args[1]
        return [{'RuleID': 'generic-api-key', 'File': os.path.join(tmp, '2', 'app.py'), 'StartLine': 2}]
    calls = _fake_leaks(monkeypatch, answer)
    rep = preflight.check_repo(d)
    assert calls and calls[0][0] == 'dir'
    assert rep.bad == [('app.py', '疑似密钥（gitleaks 规则 generic-api-key）')]


def test_gitleaks报的那一行写了preflight_ok就放过(tmp_path, monkeypatch):
    d, _ = _base(tmp_path, {'t.py': 'k = "x"  # preflight-ok 故意的'})
    _fake_leaks(monkeypatch, lambda a: [{'RuleID': 'r', 'File': os.path.join(a[1], '2', 't.py'),
                                         'StartLine': 1}])
    rep = preflight.check_repo(d)
    assert not rep.bad and rep.muted >= 1


def test_gitleaks没跑成要阻断而不是当成通过(tmp_path, monkeypatch):
    d, _ = _base(tmp_path, {'a.py': 'x = 1'})
    _fake_leaks(monkeypatch, lambda a: None)
    assert any('没跑成' in w for _, w in preflight.check_repo(d).bad)


def test_没装gitleaks_平时只提醒_查历史要阻断(tmp_path, capsys):
    d, g = _base(tmp_path, {'a.py': 'x = 1'})
    g('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'one')
    rep = preflight.check_repo(d)
    assert not rep.bad and any('gitleaks' in w for _, w in rep.warn)
    assert preflight.main([d]) == 0                       # 文献平台的提交前检查照常能过
    assert preflight.main([d, '--history']) == 1
    assert '没装 gitleaks' in capsys.readouterr().out


def test_历史里的密钥由gitleaks报_按提交去重(tmp_path, monkeypatch, capsys):
    d, g = _base(tmp_path, {'a.py': 'x = 1'})
    g('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'one')
    head = subprocess.run(['git', '-C', d, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()

    def answer(args):
        if args[0] == 'git':
            return [{'RuleID': 'aws-access-token', 'File': 'a.py', 'StartLine': 1, 'Commit': head,
                     'Date': '2026-01-02T00:00:00Z'},
                    {'RuleID': 'aws-access-token', 'File': 'a.py', 'StartLine': 1, 'Commit': head,
                     'Date': '2026-01-01T00:00:00Z'}]
        return []
    _fake_leaks(monkeypatch, answer)
    assert preflight.main([d, '--history']) == 1
    out = capsys.readouterr().out
    assert out.count('[阻断] 历史 a.py: 疑似密钥（gitleaks 规则 aws-access-token）') == 1


@pytest.mark.skipif(not shutil.which('gitleaks'), reason='这台机器没装 gitleaks')
def test_真的gitleaks_现在的文件和历史都抓得到(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv('PREFLIGHT_GITLEAKS')
    tok = 'ghp_' + 'q7Rz2Kp9Wm4Xc8Vb1Nt6Hy3Lj5Fd0Gs2Ae7U'   # 拼出来的假 GitHub 令牌  # preflight-ok
    d, g = _base(tmp_path, {'app.py': 'token = "' + tok + '"'})
    assert any('gitleaks' in w for _, w in preflight.check_repo(d).bad)
    g('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'one')
    (tmp_path / 'app.py').write_text('token = None', encoding='utf-8')
    g('add', '-A')
    g('-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'two')
    assert preflight.main([d]) == 0                       # 现在干净了
    assert preflight.main([d, '--history']) == 1          # 历史里还在
    assert '历史 app.py' in capsys.readouterr().out
