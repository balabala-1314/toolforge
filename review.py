# -*- coding: utf-8 -*-
"""给一个项目开「外部审查」：通用规矩（本仓库 review/审查员规矩.md）+ 项目自己那一节 → 项目里的完整任务说明。

    python review.py <项目目录>            生成 / 更新任务说明；项目还没有自己那一节就先建个空架子
    python review.py <项目目录> --check    只看是不是最新（不写盘），过时返回 1

为什么要「生成一份放进项目里」而不是让审查员直接来读这里：审查员（Antigravity 之类）
不一定读得到项目文件夹以外的东西。通用规矩只在这里改一处，各项目下次跑一遍就跟上。

项目自己那一节（只写这个项目特有的：先读什么、额外禁区、有没有别的机器）放在下面
CANDIDATES 的第一个已存在的位置；都没有就按项目有没有 docs/ 选一个建。生成物写在它旁边。
"""
import io
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')  # type: ignore[attr-defined]
except Exception:
    pass

REPO = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(REPO, 'review', '审查员规矩.md')
SKELETON = os.path.join(REPO, 'review', '本项目_模板.md')
CANDIDATES = ('docs/howto', 'docs', '.')
OWN = '外部审查_本项目.md'
OUT = '外部审查.md'
# 不写 toolforge 在本机的绝对路径：生成物会进别的项目，路径里可能带着用户目录
HEADER = ('<!-- 生成物，别手改：通用部分改 toolforge/review/审查员规矩.md，本项目那一节改旁边的 {own}，'
          '然后跑 python toolforge/review.py <项目目录> -->\n\n')
# 模板里的填空提示「（……）」。跟在 **标签** 后面的（如「（按顺序）」）、注释里的，都不算
BLANK = re.compile(r'(?<!\*\*)（[^）]+）')


def locate(project):
    """项目自己那一节在哪（目录, 是否已存在）。"""
    for d in CANDIDATES:
        if os.path.isfile(os.path.join(project, d, OWN)):
            return os.path.join(project, d), True
    for d in CANDIDATES:
        if os.path.isdir(os.path.join(project, d)):
            return os.path.join(project, d), False
    return project, False


def render(own_text):
    rules = io.open(RULES, encoding='utf-8').read().rstrip() + '\n'
    head = HEADER.format(own=OWN)
    return head + rules + '\n---\n\n' + own_text.strip() + '\n'


def prompt_line(project, out_path):
    rel = os.path.relpath(out_path, project).replace('\\', '/')
    return f'请对这个项目做一次只读审查。先读 {rel}，按里面的规矩做，报告写到 outputs/ 下。'


def unfilled(own):
    """模板里的填空提示，还有哪些原样留在项目那一节里。"""
    skel = re.sub(r'<!--.*?-->', '', io.open(SKELETON, encoding='utf-8').read(), flags=re.S)
    return [b for b in BLANK.findall(skel) if b in own]


def main(argv):
    if '-h' in argv or '--help' in argv:
        print(__doc__)
        return 0
    unknown = [a for a in argv if a.startswith('-') and a != '--check']
    args = [a for a in argv if not a.startswith('-')]
    # 拼错的 --check 不能落进写盘分支
    if unknown or len(args) != 1:
        print(__doc__)
        print(f'用法不对：{" ".join(unknown) or "要给且只给一个项目目录"}')
        return 2
    project = os.path.abspath(args[0])
    if not os.path.isdir(project):
        print(f'不是目录：{project}')
        return 2
    where, exists = locate(project)
    own_path, out_path = os.path.join(where, OWN), os.path.join(where, OUT)

    if '--check' in argv:
        if not exists:
            print(f'这个项目还没开审查（没有 {OWN}）')
            return 1
        want = render(io.open(own_path, encoding='utf-8').read())
        have = io.open(out_path, encoding='utf-8').read() if os.path.isfile(out_path) else None
        if have != want:
            print(f'过时了：重跑 python review.py {project}')
            return 1
        print('是最新的')
        return 0

    if not exists:
        os.makedirs(where, exist_ok=True)
        io.open(own_path, 'w', encoding='utf-8', newline='\n').write(io.open(SKELETON, encoding='utf-8').read())
        print(f'建了空架子：{own_path}')
        print('  → 先把里面每一项填上（只写这个项目特有的），再跑一次本命令。')
        return 0
    own = io.open(own_path, encoding='utf-8').read()
    left = unfilled(own)
    if left:
        print(f'{own_path} 还没填完，这些模板提示还原样留着：')
        for b in left:
            print(f'  {b}')
        return 1
    with io.open(out_path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(render(own))
    print(f'已生成：{out_path}')
    print('让用户把这一句贴给审查员：')
    print('  ' + prompt_line(project, out_path))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
