# -*- coding: utf-8 -*-
"""发布前体检 —— 把一个仓库**推到公网之前**该看的东西，一次看完。

    python preflight.py <仓库目录>            # 例：python preflight.py D:/dev/getpdf
    python preflight.py <仓库目录> --tests    # 顺带把它的测试也跑一遍
    python preflight.py <仓库目录> --history  # 再把 git 历史里加进来过的每一行也扫一遍（公开前跑）

查密钥交给 gitleaks（开源密钥扫描器，社区维护上百种格式）：装了就用它，
当前文件和（加 --history 时）全部提交历史都由它查。没装时退回本脚本内置的十几条规则，
并给一条提醒；但 --history 是公开前的最后一关，没装 gitleaks 直接阻断。
环境变量 PREFLIGHT_GITLEAKS 可指定 gitleaks.exe 的位置，写 off 则不用它（测试用）。

退出码：0 没有阻断，1 有阻断，2 用法不对（没给目录、目录不存在、不认识的参数）。

## 为什么要有它

拆 `remote-machine` 那次，"扫一遍有没有真实 IP、账号、密钥"是**临场想起来**才做的。
临场想起来的事，第二次就会忘 —— 而这件事忘一次的代价是**永久的**：
推上公网的东西，删掉了也已经被抓过、被缓存过。

所以规矩改成：**发布前跑一次这个脚本，红的一条都不许剩。**

## 它查什么（分两档，别混）

**阻断（红）** —— 有一条就别推：
  · 疑似密钥/令牌（gitleaks 查；没装时用内置规则：`sk-`、`ghp_`、AWS、私钥内容……）
  · 带明文密码的数据库地址
  · 进了版本库的密钥文件（`.env`、`id_rsa`、`*.pem` 之类）
  · 公网 IP（IPv4、IPv6 都查；内网地址只是提醒，公网地址等于把你家门牌号贴出去）
  · 你自己的用户目录路径（`C:\\Users\\某某`、`/home/某某`、`/Users/某某`）—— 会暴露真名
  · 模板占位符没填（两层大括号包起来的那种，或尖括号里写着「请填入」的那种）
  · LICENSE 缺失或没填名字；没有 README
  · `.preflight.toml` 写坏了

**提醒（黄）** —— 看一眼，确认是故意的就行：
  · 内网 IP、邮箱地址、前面像是在说版本号的四段数字
  · README 缺「怎么装」或「怎么用」
  · 没有 tests 目录
  · `.gitignore` 没挡住配置文件
  · 进了版本库却读不出来的文件

**只看进了版本库的文件**（`git ls-files`）—— 没被 git 跟踪的东西根本不会被推上去，
把它们也算进来只会制造一堆假警报，而**假警报多了，真警报就没人看了**。
每个文件**暂存区那份和磁盘上那份都看** —— 提交前检查时，真正要提交的是暂存区那份。

## 怎么让它闭嘴（两种，都要**留痕**）

有些"违规"是故意的：模板目录里就该有占位符，测试里就该种几个假密钥。
但**闭嘴的方式必须留下痕迹**，否则下次真有问题时你也看不见。

1. **整块目录**：仓库根放一个 `.preflight.toml`

       skip = ["template/**", "docs/samples/**"]

   `*` 只管一层目录，`**` 才跨层。`skip` 必须是一列字符串，写错了直接阻断（不会悄悄全放过）。

2. **单独一行**：在那一行的**注释**里写上 `preflight-ok`（`#`、`//`、`<!--`、`--`、`;` 后面）

       KEY = "sk-这是测试用的假货"   # preflight-ok 故意种的

   正文里提到这个词不算数。gitleaks 自己的 `gitleaks:allow` 标记也认。

每次都会打印这次豁免了几个文件、几行 —— 豁免多了自己看得见。
本工具自己的测试里种着假密钥和假 IP，靠第 2 种才没把自己拦下来。
"""
import functools
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile

# Windows 上 subprocess 默认会弹控制台窗口。toolforge 要能脱离任何项目
# 独立运行，所以不 import 别处的封装，自己带一份。
_NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')  # type: ignore[attr-defined]
except Exception:
    pass

_NL = chr(10)

# ── 判据表 ────────────────────────────────────────────────────────────

# 密钥长什么样。写成前缀而不是「长得像随机串」——
# 后者会把哈希、UUID、base64 图片全抓进来，假警报淹掉真警报。
SECRET_PAT = [
    # sk-proj-… / sk-svcacct-… / sk-ant-api03-… 中间带横杠，只认字母数字的话会全漏。
    # 但 sk-loading-indicator-wrapper 这种类名也带横杠 —— 由 _looks_random 再筛一道
    (r'(?<![A-Za-z0-9])sk-[A-Za-z0-9_\-]{16,}', 'OpenAI/Claude/DeepSeek 那一类的 API key'),
    (r'sk_live_[A-Za-z0-9]{16,}', 'Stripe 正式密钥'),
    (r'gh[pousr]_[A-Za-z0-9]{20,}', 'GitHub 令牌'),
    (r'github_pat_[A-Za-z0-9_]{20,}', 'GitHub 细粒度令牌'),
    (r'glpat-[A-Za-z0-9_\-]{20,}', 'GitLab 令牌'),
    (r'\bhf_[A-Za-z0-9]{30,}', 'Hugging Face 令牌'),
    (r'pypi-AgE[A-Za-z0-9_\-]{50,}', 'PyPI 令牌'),
    (r'\bnpm_[A-Za-z0-9]{36}', 'npm 令牌'),
    (r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b', 'AWS Access Key'),
    (r'-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----', '私钥文件的内容'),
    (r'xox[baprs]-[A-Za-z0-9-]{10,}', 'Slack 令牌'),
    (r'AIza[0-9A-Za-z_\-]{30,}', 'Google API key'),
]

# 带明文密码的数据库地址。密码是 password / *** / ${X} 这类的是示例，不算
# 「+驱动名」：postgresql+asyncpg、mysql+pymysql、mongodb+srv；用户名可空：redis://:密码@  # preflight-ok 举例
DB_URL = re.compile(r'\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|amqp)(?:\+[A-Za-z0-9_]+)?://'
                    r'[^\s:/@]*:([^\s/@]+)@')
DB_FAKE_PW = re.compile(r'(?i)^(?:pass(?:word|wd)?|pwd|secret|x+|\*+|<[^>]*>|\$\{?\w+\}?|\{\w+\}|%\w+%)$')

# 文档里可以放心写的地址：RFC 5737 专门留给举例用的三段（按前缀），加上几个**单独的**地址。
# 单独的地址必须整个相等 —— 当前缀用的话，1.1.1.123、8.8.8.88 这种真地址也会被放过。  # preflight-ok 举例
DOC_SAFE_NET = ('192.0.2.', '198.51.100.', '203.0.113.')
DOC_SAFE_IP = {'127.0.0.1', '0.0.0.0', '255.255.255.255', '8.8.8.8', '1.1.1.1', '1.2.3.4'}
# 内网 / 不上公网的地址交给 ipaddress 判：除了 10. 192.168. 172.16-31.，还有 Tailscale 这类用的 100.64.0.0/10
def _not_public(ip):
    return not ipaddress.IPv4Address(ip).is_global
IPV4 = re.compile(r'(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])')
EC2_HOST = re.compile(r'\bec2-(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})\.')
# IPv6 先粗筛，再交给 ipaddress 判是不是合法的公网地址。公网单播都在 2000::/3，  # preflight-ok 举例
# 第一段是四位、以 2 或 3 开头 —— 这样 a[1::2] 这种代码不会被当成地址。
IPV6 = re.compile(r'(?<![\w:.])([23][0-9A-Fa-f]{3}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:])')
_DOC6 = ipaddress.IPv6Network('2001:db8::/32')   # 写文档专用的那一段

PLACEHOLDER = [r'\{\{[A-Z_]+\}\}', r'<请填入[^>]*>', r'TODO：填', r'FIXME']  # preflight-ok 这是判据表本身

# 「版本 1.0.90.0」「v1.0.90.0」这种：**同一行**、紧挨着前面出现，就八成不是地址。
# 别放单个「版」字（「出版商」「线上版服务器」），也别放「空格+v」（「via」「vps_host」）。
VERSIONISH = re.compile(r'(?:版本|(?i:version|ver\.|build))[^\n]{0,12}$|(?<![A-Za-z])v$')

# 进了版本库就该拦的文件名（内容未必长得像密钥，比如 .env 里的 XXX_API_KEY=随便什么）
RISKY_NAME = re.compile(r'(?i)(?:^|/)(?:\.env(?:\.(?!example$|sample$|template$|dist$)[^/]+)?'
                        r'|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|p12|pfx|key))$')

# 用户目录：Windows 任意盘符、WSL / Git Bash、Linux、macOS。用户名不许含空白和标点，
# 否则「C:/Users/user directory on Windows」会把后面的英文连成名字。
# 中文标点也排除，否则「C:/Users/user，不用改」会连成名字「user，不用改」
_NAME = r'''([^\s\\/"'`<>{}()\[\]:*?|,;%$~，。；：！？、“”‘’（）【】《》]+)'''
USER_DIR = [
    re.compile(r'(?:[A-Za-z]:[\\/]+|/mnt/[A-Za-z]/|(?<![\w.])/[A-Za-z]/|(?<![\w.\-])/)Users[\\/]+' + _NAME),
    re.compile(r'(?<![\w.\-])/home/' + _NAME),
]
# 写文档时公认的「某个人」，不是真名
USER_OK = {'public', 'default', 'username', 'user', 'you', 'yourname', 'your_name', 'name',
           'me', 'xxx', '你', '某某', '用户名', 'runner', 'ubuntu', 'shared',
           'administrator', 'admin', 'node', 'root', 'guest'}   # 系统 / 容器的默认账号，不是人名

# 二进制与生成物不必看
SKIP_EXT = {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.pdf', '.zip', '.pyc',
            '.woff', '.woff2', '.ttf', '.mp4', '.xlsx', '.docx',
            '.sqlite', '.sqlite3', '.db', '.parquet', '.gz', '.7z', '.whl', '.pt', '.onnx'}


def _looks_random(s):
    """sk- 后面得有一段 ≥16 位、字母数字混着的串，才像真密钥。英文类名（sk-loading-indicator）不像。"""
    return any(len(seg) >= 16 and re.search(r'\d', seg) and re.search(r'[A-Za-z]', seg)
               for seg in s.split('-'))


class Report:
    def __init__(self):
        self.bad, self.warn = [], []
        self.skipped_files = 0     # 被 .preflight.toml 跳过的文件数 —— 豁免要看得见
        self.muted = 0             # 被 preflight-ok 豁免的行数

    def block(self, where, what):
        if (where, what) not in self.bad:
            self.bad.append((where, what))

    def note(self, where, what):
        if (where, what) not in self.warn:
            self.warn.append((where, what))


class BadConfig(Exception):
    pass


def tracked_files(repo):
    """只看进了版本库的文件 —— 没被跟踪的推不上去。

    必须 `-z`：git 默认（core.quotepath=true）会把中文文件名转成带引号的八进制串，
    按那个假名字打不开文件，整份就漏查了。"""
    try:
        p = subprocess.run(['git', '-C', repo, 'ls-files', '-z'],
                           capture_output=True, timeout=60, creationflags=_NOWIN)
        if p.returncode == 0:
            names = p.stdout.decode('utf-8', 'replace').split('\0')
            return [n for n in names if n.strip()]
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def staged_blobs(repo, files):
    """暂存区里每个文件的内容（字节）。提交前检查时要提交的是这一份，不是磁盘上那份。"""
    if not files:
        return {}
    try:
        p = subprocess.run(['git', '-C', repo, 'cat-file', '--batch'],
                           input=''.join(f':{f}\n' for f in files).encode('utf-8'),
                           capture_output=True, timeout=300, creationflags=_NOWIN)
    except (OSError, subprocess.SubprocessError):
        return {}
    out, i, blobs = p.stdout, 0, {}
    for f in files:
        nl = out.find(b'\n', i)
        if nl < 0:
            break
        head = out[i:nl].split()
        i = nl + 1
        if len(head) == 3 and head[1] == b'blob' and head[2].isdigit():
            n = int(head[2])
            blobs[f] = out[i:i + n]
            i += n + 1
    return blobs


def load_skip(repo):
    """读 `.preflight.toml` 里的 skip 清单（没有这个文件就是空的；写坏了抛 BadConfig）。

    为什么需要它：模板目录、示例数据这类地方**本来就该**长得像违规。
    没有豁免口的检查，人只会学会无视它 —— 那就等于没有检查。
    为什么写坏了要喊：skip = "template/**"（少了方括号）按字符拆开，里面有个 *，等于全仓库免检。
    """
    path = os.path.join(repo, '.preflight.toml')
    if not os.path.isfile(path):
        return []
    import tomllib
    try:
        with io.open(path, 'rb') as fh:
            conf = tomllib.load(fh)
    except (OSError, ValueError) as e:
        raise BadConfig(f'读不了：{e}')
    skip = conf.get('skip', [])
    if not isinstance(skip, list) or not all(isinstance(x, str) and x.strip() for x in skip):
        raise BadConfig('skip 必须是一列字符串，例：skip = ["template/**"]')
    return skip


@functools.lru_cache(maxsize=None)
def _glob_re(pat):
    """`*` 只匹配一层（不跨 /），`**` 跨层。fnmatch 的 * 会跨 /，docs/* 就把 docs/sub/ 也放了。"""
    pat = pat.strip().lstrip('/')
    out, i = [], 0
    while i < len(pat):
        if pat.startswith('**/', i):
            out.append('(?:.*/)?')
            i += 3
        elif pat.startswith('**', i):
            out.append('.*')
            i += 2
        elif pat[i] == '*':
            out.append('[^/]*')
            i += 1
        elif pat[i] == '?':
            out.append('[^/]')
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    body = ''.join(out)
    if pat.endswith('/'):
        body += '.*'                      # 「docs/samples/」= 这个目录下全部
    return re.compile(body + r'\Z')


def skipped(rel, patterns):
    rel = rel.replace(os.sep, '/')
    return any(_glob_re(p).match(rel) for p in patterns)


def decode(raw):
    """按文件头认编码：PowerShell 的 > 和 Out-File 默认存 UTF-16，硬按 UTF-8 读，正则全失效。"""
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        text = raw.decode('utf-16', 'replace')
    elif b'\x00' in raw[:8192]:
        return ''                         # 二进制（跟 git 判二进制同一条规矩），当文本扫只会出假提醒
    elif raw.startswith(b'\xef\xbb\xbf'):
        text = raw[3:].decode('utf-8', 'replace')
    else:
        text = raw.decode('utf-8', 'replace')
    # 统一换行：暂存区存 \n、Windows 磁盘上是 \r\n，不统一的话同一份内容会被当成两份、扫两遍
    return text.replace('\r\n', '\n')


def read(path):
    """读不出来返回 None（别返回空串 —— 那就分不清「是空的」和「没查」）。"""
    try:
        with io.open(path, 'rb') as fh:
            return decode(fh.read())
    except OSError:
        return None


# 在一行的**注释**里写上这个词，这一行就不查了。**必须留痕** —— 悄悄关掉检查等于没有检查。
# 只认注释：正文里提一句这个词就整行免检，太宽了。
MUTE = 'preflight-ok'
# 网址里的 //（https://）和命令行参数的 --（--tests）不是注释，别认成注释
MUTE_RE = re.compile(r'(?:#|(?<!:)//|/\*|<!--|(?:^|(?<=\s))--(?=\s)|;)[^\n]*?' + MUTE)


def scan_text(rel, text, rep, secrets=True):
    """逐行查。**按行而不是按整篇**，是为了让「这一行是故意的」能单独豁免。

    secrets=False：密钥交给 gitleaks 查了，这里不再用内置规则（数据库地址仍然查，gitleaks 不专门管它）。"""
    lines = text.splitlines()
    kept = [l for l in lines if not MUTE_RE.search(l)]
    rep.muted += len(lines) - len(kept)
    text = _NL.join(kept)

    for pat, name in (SECRET_PAT if secrets else ()):
        for m in re.finditer(pat, text):
            if m.group(0).startswith('sk-') and not _looks_random(m.group(0)[3:]):
                continue
            rep.block(rel, f'疑似{name}')
            break
    for m in DB_URL.finditer(text):
        if not DB_FAKE_PW.match(m.group(1)):
            rep.block(rel, '疑似带明文密码的数据库地址')
            break

    for line in kept:
        cands = [(m.group(1), m.start()) for m in IPV4.finditer(line)]
        cands += [(m.group(1).replace('-', '.'), m.start()) for m in EC2_HOST.finditer(line)]
        for ip, start in cands:
            if any(int(x) > 255 for x in ip.split('.')):
                continue                      # 一看就不是地址
            if ip in DOC_SAFE_IP or ip.startswith(DOC_SAFE_NET):
                continue
            if _not_public(ip):
                rep.note(rel, f'内网地址 {ip}（确认是示例就行）')
            elif VERSIONISH.search(line[max(0, start - 16):start]):
                # 四段式版本号（1.0.90.0）跟 IP 长得一模一样。硬判成地址会天天误报，
                # 而**误报多了真的那条就没人看了** —— 所以只提醒，把判断交回给人。
                rep.note(rel, f'{ip} 前面像是在说版本，确认它不是地址就行')
            else:
                rep.block(rel, f'公网地址 {ip} —— 等于把门牌号贴出去')
        for m in IPV6.finditer(line):
            try:
                a = ipaddress.IPv6Address(m.group(1))
            except ValueError:
                continue
            if a in _DOC6 or not a.is_global:
                continue
            rep.block(rel, f'公网 IPv6 地址 {m.group(1)}')

    for pat in PLACEHOLDER:
        if re.search(pat, text):
            rep.block(rel, f'模板占位符没填（{pat}）')

    # 你自己的用户目录会暴露真名
    for pat in USER_DIR:
        for m in pat.finditer(text):
            who = m.group(1).rstrip('.')
            if who and who.lower() not in USER_OK:
                rep.block(rel, f'写死了某个人的用户目录（{m.group(0)}）')

    for m in re.finditer(r'[\w.\-]+@[\w\-]+\.[A-Za-z]{2,}', text):
        rep.note(rel, f'邮箱地址 {m.group(0)}')


# ── gitleaks：查密钥 ─────────────────────────────────────────────────
#
# 为什么换成它：自己写的十几条前缀规则只认得写进去的那几种，新出的格式（换了前缀的 key、
# 某家云厂商的令牌）一律漏。gitleaks 是专门干这个的开源工具，规则由社区一直在更新，
# 还原生会翻 git 历史。我们只负责：喂它该查的东西、把它的结果按本工具的豁免规矩过一遍、翻成中文。

def gitleaks_path():
    """找 gitleaks。PREFLIGHT_GITLEAKS=off 表示不用（测试要稳定地走内置规则）。"""
    env = os.environ.get('PREFLIGHT_GITLEAKS', '').strip()
    if env.lower() == 'off':
        return None
    if env:
        return env if os.path.isfile(env) else None
    return shutil.which('gitleaks')


def _run_gitleaks(exe, args, cwd=None):
    """跑一次 gitleaks，返回它报的发现（list）；没跑成返回 None —— 没跑成绝不能当成「没发现」。"""
    fd, report = tempfile.mkstemp(suffix='.json', prefix='gitleaks-')
    os.close(fd)
    try:
        # --exit-code 0：发现密钥也返回 0，于是非 0 只表示「出错了」；--redact：密钥本身不进报告
        p = subprocess.run([exe, *args, '--report-format', 'json', '--report-path', report,
                            '--exit-code', '0', '--redact', '--no-banner', '--log-level', 'error'],
                           cwd=cwd, capture_output=True, timeout=1800, creationflags=_NOWIN)
        if p.returncode != 0:
            return None
        with io.open(report, encoding='utf-8') as fh:
            data = fh.read().strip()
        found = json.loads(data) if data else []
        return found if isinstance(found, list) else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    finally:
        try:
            os.remove(report)
        except OSError:
            pass


def _config_args(repo):
    """仓库自己有 .gitleaks.toml / .gitleaksignore 就带上（gitleaks 自己的豁免方式）。"""
    args = []
    if os.path.isfile(os.path.join(repo, '.gitleaks.toml')):
        args += ['--config', os.path.join(repo, '.gitleaks.toml')]
    if os.path.isfile(os.path.join(repo, '.gitleaksignore')):
        args += ['--gitleaks-ignore-path', os.path.join(repo, '.gitleaksignore')]
    return args


def _muted_line(text, n):
    """gitleaks 报的第 n 行（从 1 数）注释里写了 preflight-ok 吗。"""
    lines = (text or '').splitlines()
    return 1 <= n <= len(lines) and bool(MUTE_RE.search(lines[n - 1]))


def _what(f):
    return f'疑似密钥（gitleaks 规则 {f.get("RuleID") or "?"}）'


def gitleaks_current(exe, repo, texts, rep):
    """查现在的文件：把要查的内容（暂存区那份、磁盘那份）写进临时目录，让 gitleaks 一次查完。

    不直接 `gitleaks dir 仓库`：那会把没进版本库的东西（.env、outputs/）也查进来，
    满屏假警报；而且看不到暂存区那份。texts: [(相对路径, 文本), ...]"""
    if not texts:
        return True
    with tempfile.TemporaryDirectory(prefix='preflight-') as tmp:
        where = {}
        for i, (rel, text) in enumerate(texts):
            sub = os.path.join(tmp, str(i))
            path = os.path.join(sub, *rel.split('/'))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with io.open(path, 'w', encoding='utf-8', newline='\n') as fh:
                fh.write(text)
            where[str(i)] = (rel, text)
        found = _run_gitleaks(exe, ['dir', tmp, *_config_args(repo)])
        if found is None:
            return False
        for f in found:
            parts = os.path.relpath(str(f.get('File', '')), tmp).replace('\\', '/').split('/', 1)
            if parts[0] not in where:
                continue
            rel, text = where[parts[0]]
            if _muted_line(text, int(f.get('StartLine') or 0)):
                rep.muted += 1
                continue
            rep.block(rel, _what(f))
    return True


def gitleaks_history(exe, repo, skip, rep):
    """查全部提交历史（所有分支和标签）。同一文件同一种密钥出现在多个提交里只报一条。"""
    found = _run_gitleaks(exe, ['git', repo, '--log-opts=--all', *_config_args(repo)])
    if found is None:
        return False
    # 要看那一行有没有 preflight-ok，得把那个提交里的文件取出来
    keys = list(dict.fromkeys(f'{f.get("Commit")}:{f.get("File")}' for f in found))
    files = {}
    if keys:
        try:
            p = subprocess.run(['git', '-C', repo, 'cat-file', '--batch'],
                               input=''.join(k + '\n' for k in keys).encode('utf-8'),
                               capture_output=True, timeout=300, creationflags=_NOWIN)
            out, i = p.stdout, 0
            for k in keys:
                nl = out.find(b'\n', i)
                if nl < 0:
                    break
                head = out[i:nl].split()
                i = nl + 1
                if len(head) == 3 and head[1] == b'blob' and head[2].isdigit():
                    n = int(head[2])
                    files[k] = decode(out[i:i + n])
                    i += n + 1
        except (OSError, subprocess.SubprocessError):
            pass
    hits = {}
    for f in sorted(found, key=lambda f: str(f.get('Date', ''))):
        path = str(f.get('File', '')).replace('\\', '/')
        if skipped(path, skip) or VENDORED.search(path):
            continue
        if _muted_line(files.get(f'{f.get("Commit")}:{f.get("File")}'), int(f.get('StartLine') or 0)):
            rep.muted += 1
            continue
        hits.setdefault((path, _what(f)), []).append(str(f.get('Commit', ''))[:7])
    for (path, what), cs in hits.items():
        cs = list(dict.fromkeys(cs))
        more = f'，共 {len(cs)} 个提交' if len(cs) > 1 else ''
        rep.block(f'历史 {path}', f'{what}（最早见于提交 {cs[0]}{more}）')
    return True


def check_repo(repo, run_tests=False):
    rep = Report()
    files = tracked_files(repo)
    if files is None:
        rep.block('.', '这不是一个 git 仓库（或 git 跑不起来）——'
                       '没法判断哪些文件会被推上去')
        return rep

    try:
        skip = load_skip(repo)
    except BadConfig as e:
        rep.block('.preflight.toml', f'写坏了（{e}）—— 豁免清单不可信，先修好')
        skip = []
    todo = []
    for rel in files:
        if RISKY_NAME.search(rel):
            rep.block(rel, '这种文件（密钥 / 环境配置）不该进版本库 —— 用 git rm --cached 拿出来')
        if os.path.splitext(rel)[1].lower() in SKIP_EXT:
            continue
        if skipped(rel, skip):
            rep.skipped_files += 1
            continue
        todo.append(rel)
    # 先筛再取暂存区内容：图片、PDF、豁免目录不必从 git 里读出来
    blobs = staged_blobs(repo, todo)

    def content(rel):
        """暂存区那份优先（要提交的就是它），没有再看磁盘。"""
        return decode(blobs[rel]) if rel in blobs else read(os.path.join(repo, rel))

    exe = gitleaks_path()
    for_leaks = []                        # 交给 gitleaks 查密钥的 (文件, 内容)
    for rel in todo:
        # 暂存区那份（马上要提交的）和磁盘那份（下一次要提交的）都看
        texts = []
        if rel in blobs:
            texts.append(decode(blobs[rel]))
        disk = read(os.path.join(repo, rel))
        if disk is not None and disk not in texts:
            texts.append(disk)
        if not texts and os.path.exists(os.path.join(repo, rel)):
            rep.note(rel, '进了版本库，但读不出来，没查')
        for t in texts:
            scan_text(rel, t, rep, secrets=exe is None)
            if exe and t.strip():
                for_leaks.append((rel, t))
    if exe is None:
        rep.note('密钥', '没装 gitleaks，密钥只用内置的十几条规则查了（漏得多）。'
                         '装法见 toolforge 的 README')
    elif not gitleaks_current(exe, repo, for_leaks, rep):
        rep.block('密钥', f'gitleaks 没跑成（{exe}），密钥没查 —— 不能当成通过')

    lower = [f.lower() for f in files]
    lic_names = [f for f, l in zip(files, lower)
                 if re.fullmatch(r'(?:license|licence|copying)(?:\.(?:md|txt|rst))?', l)]

    if not lic_names:
        rep.block('.', '没有 LICENSE —— 公开仓库不写许可证，'
                       '法律上等于「保留所有权利」，别人不敢用')
    else:
        lic = content(lic_names[0]) or ''
        if not lic.strip():
            rep.block(lic_names[0], '许可证是空的')
        # <http://…> 是 Apache / GPL 正文自带的网址，不是占位符；[year] [fullname] 是 GitHub 模板的占位符
        elif re.search(r'<(?!https?://)[^>]*>|请填入|\[(?:year|yyyy|fullname|full name|name|owner'
                     r'|name of copyright owner)\]', lic, re.I):
            rep.block(lic_names[0], '许可证里还留着占位符（版权人没填）')

    if 'readme.md' not in lower:
        rep.block('.', '没有 README —— 陌生人打开只能看到一堆代码')
    else:
        rd = content(files[lower.index('readme.md')]) or ''
        if not re.search(r'装|安装|install|Install', rd):
            rep.note('README.md', '没写「怎么装」')
        if not re.search(r'用法|怎么用|使用|Usage|```', rd):
            rep.note('README.md', '没写「怎么用」，也没有一段示例')

    if not any(f.startswith('tests/') or '/tests/' in f for f in files):
        rep.note('.', '没有 tests/ —— 别人不敢改你的代码')

    gi = os.path.join(repo, '.gitignore')
    if os.path.isfile(gi):
        ign = read(gi) or ''
        # 只是提醒「有没有在挡」：挡住任意一种就算有这个意识了，不逐条要求
        if not any(risky in ign for risky in ('.env', 'config.toml', 'machines.toml', 'secrets')):
            rep.note('.gitignore', '没看到挡配置/密钥文件的规则'
                                   '（这类文件一旦提交，改回来也留在历史里）')
    else:
        rep.note('.', '没有 .gitignore')

    if run_tests:
        p = subprocess.run([sys.executable, '-m', 'pytest', '-q'], cwd=repo,
                           capture_output=True, timeout=900, creationflags=_NOWIN)
        out = (p.stdout or b'').decode('utf-8', 'replace').strip().splitlines()
        tail = out[-1] if out else '（没有输出）'
        if p.returncode != 0:
            rep.block('tests', f'测试没过：{tail}')
        else:
            print(f'测试：{tail}')

    return rep


VENDORED = re.compile(r'(?:^|/)(?:node_modules|vendor|site-packages|\.venv|venv)/')


def check_history(repo, rep):
    """把 git 历史里**每一次加进来的行**都扫一遍（所有分支和标签）。

    为什么要有：删掉的密钥还在历史里，推上去照样能被翻出来。只报阻断（提醒在历史里全是噪音），
    同一个问题出现在多个提交里只报一条，附第一次出现的提交。
    另外列出历史里出现过的作者邮箱 —— 推上公网后谁都看得到。
    密钥交给 gitleaks（gitleaks_history）；下面逐行扫的只管地址、用户目录、进过版本库的密钥文件。
    """
    try:
        skip = load_skip(repo)
    except BadConfig:
        skip = []                         # check_repo 已经报过了
    cmd = ['git', '-C', repo, '-c', 'core.quotepath=false', 'log', '--all', '-p', '-U0',
           '--no-color', '--no-renames', '--format=@@commit %h']
    found = {}                            # (文件, 问题) -> [提交, ...]
    commits = 0
    exe = gitleaks_path()
    if exe is None:
        # 公开前的最后一关：内置那十几条规则漏得太多，不能拿它当「历史里没密钥」的结论
        rep.block('历史', '没装 gitleaks，历史里的密钥没法可靠地查 —— 装上再跑（装法见 toolforge 的 README）')
    elif not gitleaks_history(exe, repo, skip, rep):
        rep.block('历史', f'gitleaks 没跑成（{exe}），历史里的密钥没查 —— 不能当成通过')

    vendored = set()

    def flush(commit, path, added):
        if not path or not added:
            return
        if os.path.splitext(path)[1].lower() in SKIP_EXT or skipped(path, skip):
            return
        # 别人的代码（第三方包）：动辄几 MB 一行的压缩 JS，扫它慢得要命，又不会有你的密钥
        if VENDORED.search(path):
            vendored.add(path)
            return
        r = Report()
        # 密钥由上面的 gitleaks 查；这里只查地址、用户目录这些它不管的（没装时内置规则照样跑一遍）
        scan_text(path, _NL.join(added), r, secrets=exe is None)
        rep.muted += r.muted
        for _, what in r.bad:
            # 历史里只关心「泄露」：没填的占位符删了就没事了，不算
            if not what.startswith('模板占位符'):
                found.setdefault((path, what), []).append(commit)

    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             creationflags=_NOWIN)
    except OSError:
        rep.block('history', 'git 跑不起来，历史没查')
        return
    commit, path, added, prev = None, None, [], ''
    for raw in p.stdout:
        line = raw.decode('utf-8', 'replace').rstrip('\r\n')
        # 「+++ b/文件」只有紧跟在「--- 」后面才是文件头；内容行本身以 ++ 开头时别认错
        prev, is_head = line, prev.startswith('--- ') and line.startswith('+++ ')
        if line.startswith('@@commit '):
            flush(commit, path, added)
            commit, path, added = line.split()[1], None, []
            commits += 1
        elif line.startswith('diff --git '):
            flush(commit, path, added)
            path, added = None, []
        elif is_head:
            path = line[6:] if line.startswith('+++ b/') else None
            if path and VENDORED.search(path):
                vendored.add(path)
                path = None               # 这个文件的内容行一行都不收
            if path and RISKY_NAME.search(path):
                found.setdefault((path, '这种文件（密钥 / 环境配置）进过版本库'), []).append(commit)
        elif line.startswith('+') and path:
            added.append(line[1:])
    flush(commit, path, added)
    p.wait()

    for (path, what), cs in found.items():
        cs = list(dict.fromkeys(cs))
        more = f'，共 {len(cs)} 个提交' if len(cs) > 1 else ''
        rep.block(f'历史 {path}', f'{what}（最早见于提交 {cs[-1]}{more}）')

    try:
        q = subprocess.run(['git', '-C', repo, 'log', '--all', '--format=%ae%n%ce'],
                           capture_output=True, timeout=120, creationflags=_NOWIN)
        mails = sorted({m for m in q.stdout.decode('utf-8', 'replace').split() if '@' in m})
    except (OSError, subprocess.SubprocessError):
        mails = []
    for m in mails:
        if not m.endswith(('noreply.github.com', 'noreply@anthropic.com')):
            rep.note('历史 作者邮箱', f'{m}（推上公网后谁都看得到；不想露就另建不带历史的仓库）')
    print(f'历史：扫了 {commits} 个提交。')
    if vendored:
        dirs = sorted({VENDORED.search(v).group(0) for v in vendored})
        rep.note('历史', f'跳过了 {len(vendored)} 个第三方包文件（{"、".join(dirs[:3])}'
                         f'{" 等" if len(dirs) > 3 else ""}）—— 第三方包进过版本库，仓库会很大')


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if '-h' in argv or '--help' in argv:
        print(__doc__)
        return 0
    flags = [a for a in argv if a.startswith('-')]
    args = [a for a in argv if not a.startswith('-')]
    unknown = [a for a in flags if a not in ('--tests', '--history')]
    # 被别的脚本调用时，「没给目录」「拼错参数」都不能当成通过
    if unknown or len(args) != 1:
        print(__doc__)
        print(f'用法不对：{" ".join(unknown) or "要给且只给一个仓库目录"}')
        return 2
    repo = os.path.abspath(args[0])
    if not os.path.isdir(repo):
        print(f'找不到这个目录：{repo}')
        return 2

    print(f'体检：{repo}{_NL}')
    rep = check_repo(repo, run_tests='--tests' in flags)
    if '--history' in flags and tracked_files(repo) is not None:
        check_history(repo, rep)

    for where, what in rep.bad:
        print(f'  [阻断] {where}: {what}')
    for where, what in rep.warn:
        print(f'  [提醒] {where}: {what}')

    print()
    if rep.skipped_files or rep.muted:
        print(f'豁免：.preflight.toml 跳过 {rep.skipped_files} 个文件，preflight-ok 豁免 {rep.muted} 行。')
    if rep.bad:
        print(f'✗ {len(rep.bad)} 条阻断、{len(rep.warn)} 条提醒 —— **先别推**。')
        return 1
    print(f'✓ 没有阻断项（{len(rep.warn)} 条提醒，自己看一眼是不是故意的）。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
