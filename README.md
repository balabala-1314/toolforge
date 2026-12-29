# toolforge · 给项目做体检

两件事：**发布前体检**（`preflight.py`）和**外部审查**（`review.py`，请别的 AI 只读审查）。

## 发布前体检

一个仓库**推到公网之前**（或者每次提交之前），查它有没有不该公开的东西。

```bash
python preflight.py <仓库目录>            # 例：python preflight.py D:/dev/remote-machine
python preflight.py <仓库目录> --tests    # 顺带把它的测试也跑一遍
python preflight.py <仓库目录> --history  # 公开前：再把 git 历史里加进来过的每一行扫一遍
```

- **阻断**（有一条就别推）：疑似密钥/令牌（交给 gitleaks 查，见下）、带明文密码的数据库地址、进了版本库的 `.env` / 私钥文件、公网 IP（含 IPv6）、
  写死的用户目录（Windows / Linux / macOS）、没填的占位符、缺许可证或没填版权人、缺 README、`.preflight.toml` 写坏了
- **提醒**：内网 IP、邮箱、像版本号的四段数字、README 缺段落、没有测试、`.gitignore` 没挡配置文件

退出码：0 没有阻断，1 有阻断，2 用法不对（没给目录、拼错参数）。

默认只看进了版本库的文件（`git ls-files`），暂存区那份和磁盘那份都看。删掉的东西还在历史里 ——
公开前加 `--history`：扫所有分支和标签里加进来过的行（只报泄露类阻断），并列出历史里的作者邮箱。

### 查密钥用 gitleaks

密钥格式太多、还一直在出新的，自己写的十几条规则跟不上，所以查密钥交给
[gitleaks](https://github.com/gitleaks/gitleaks)（开源，规则由社区维护）。
平时查现在的文件；加 `--history` 时它把**全部提交历史**（所有分支和标签）也查一遍。

- **装法**：到 gitleaks 的 GitHub 发布页下载 `gitleaks_<版本>_windows_x64.zip`，把里面的 `gitleaks.exe`
  放进任何一个在 PATH 里的文件夹（这台机器放在 `%USERPROFILE%\bin`）。`gitleaks version` 能出版本号就行。
- **没装时**：平时退回内置规则，并给一条提醒（文献平台的提交前检查照常能用）；
  `--history` 直接阻断 —— 公开前的最后一关不能拿漏得多的规则当结论。
- **gitleaks 跑出错**：阻断，不当成通过。
- **豁免**：`preflight-ok` 照样认；gitleaks 自己的 `gitleaks:allow` 行内标记、仓库根的 `.gitleaks.toml` / `.gitleaksignore` 也认。
- 环境变量 `PREFLIGHT_GITLEAKS` 可指定 `gitleaks.exe` 的位置；写 `off` 就不用它（本仓库的测试这样做，结果才不随机器变）。
脚本查不了的另按 [发布检查单.md](发布检查单.md) 人工看一遍。

故意的"违规"（测试里种的假密钥）在那一行的注释里写 `preflight-ok`；整块目录豁免写进仓库根的 `.preflight.toml`
（`skip = ["template/**"]`，`*` 不跨目录、`**` 才跨）。每次都会打印豁免了几个文件、几行。

## 外部审查

```bash
python review.py <项目目录>            # 第一次建「本项目」空架子；填完再跑一次，生成项目里的 外部审查.md
python review.py <项目目录> --check    # 只看是不是最新
```

通用规矩只有一份：`review/审查员规矩.md`（只读、证据、数清同类、报告格式）。各项目只写自己特有的一节
（`外部审查_本项目.md`：先读什么、额外禁区、有没有别的机器），生成物 `外部审查.md` 放在项目里 ——
审查员（Antigravity 之类）不一定读得到项目以外的文件。收到报告后 Claude Code 怎么复核，见 `skill/SKILL.md`。

规矩里除了找毛病，还让审查员「先想换我会怎么做、再读代码」，可以免费只读地上网查（搜索词不许带项目里的东西），
并在报告里提最多 3 条「换条路 / 借现成的」建议，每条必须写清对标谁、怎么借、划不划算、什么时候动。
大功能动手前也可以请它**先审方案**（做法见 `skill/SKILL.md`）。
单次改动也可以送审（审查包 `review/审查包_模板.md`，规矩里有「改动审查」一节）；边界清楚的小模块可以交给 Antigravity 在
`ag/<主题>` 分支的单独文件夹里做（任务单 `review/任务单_模板.md`、交回单 `review/交回单_模板.md`），Claude 验收后再合。
2026-11-30 在文献平台上用 Gemini 试了两轮后定下来的。

## 谁在用它

- 文献平台的提交前检查（`host/deploy/githooks/pre-commit`）按 `../toolforge/preflight.py` 找它 —— **别改这个文件夹名或位置**。
- 全局技能：`python install.py` 装到 `~/.claude/skills/toolforge/`。

## 历史

2026-09 建的时候还有「开新工具的骨架」和拆分计划、正本登记；
两个多月没用上，2026-11-27 精简成只剩体检。旧的全在 git 标签 `before-slim-20261127`。

需要 Python 3.11+，不依赖第三方 Python 库（跑测试要 pytest）。查密钥要另装 gitleaks（见上）。
