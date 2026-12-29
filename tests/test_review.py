# -*- coding: utf-8 -*-
"""外部审查的任务说明生成 —— 第一次建空架子、没填完不生成、填完生成、--check 认得过时。"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import review  # noqa: E402


def test_第一次建空架子_放进docs_howto(tmp_path):
    (tmp_path / 'docs' / 'howto').mkdir(parents=True)
    assert review.main([str(tmp_path)]) == 0
    own = tmp_path / 'docs' / 'howto' / review.OWN
    assert own.exists() and not (tmp_path / 'docs' / 'howto' / review.OUT).exists()


def test_没有docs就放根目录(tmp_path):
    review.main([str(tmp_path)])
    assert (tmp_path / review.OWN).exists()


def test_没填完不生成(tmp_path):
    review.main([str(tmp_path)])
    assert review.main([str(tmp_path)]) == 1
    assert not (tmp_path / review.OUT).exists()


def test_填完生成_通用加本项目_check认得过时(tmp_path):
    (tmp_path / review.OWN).write_text('## 本项目\n\n额外禁区：不许部署。\n', encoding='utf-8')
    assert review.main([str(tmp_path)]) == 0
    out = io.open(str(tmp_path / review.OUT), encoding='utf-8').read()
    assert '只看不改' in out and '不许部署' in out and '生成物' in out
    assert review.main([str(tmp_path), '--check']) == 0
    (tmp_path / review.OWN).write_text('## 本项目\n\n额外禁区：不许部署、不许取数据。\n', encoding='utf-8')
    assert review.main([str(tmp_path), '--check']) == 1


def test_给用户的那句话指向生成物(tmp_path):
    line = review.prompt_line(str(tmp_path), str(tmp_path / 'docs' / 'howto' / review.OUT))
    assert 'docs/howto/外部审查.md' in line and '只读' in line


# ───────── 2026-12-01 外部审查复核后补的 ─────────

def test_后面几项没填也不生成(tmp_path):
    """以前只认前两处提示，「额外禁区」「别的机器」原样留着也照样生成。"""
    review.main([str(tmp_path)])
    own = tmp_path / review.OWN
    text = own.read_text(encoding='utf-8')
    for b in review.unfilled(text)[:4]:
        text = text.replace(b, '已填')
    own.write_text(text, encoding='utf-8')
    assert review.unfilled(text)
    assert review.main([str(tmp_path)]) == 1
    assert not (tmp_path / review.OUT).exists()


def test_拼错参数不写盘(tmp_path):
    assert review.main([str(tmp_path), '--chek']) == 2
    assert review.main(['--check']) == 2
    assert review.main([str(tmp_path), '--help']) == 0
    assert not (tmp_path / review.OWN).exists()


def test_生成物不带本机绝对路径(tmp_path):
    (tmp_path / review.OWN).write_text('## 本项目\n\n不许部署。\n', encoding='utf-8')
    review.main([str(tmp_path)])
    out = (tmp_path / review.OUT).read_text(encoding='utf-8')
    assert review.REPO.replace(chr(92), '/') not in out
