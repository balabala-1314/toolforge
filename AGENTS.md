# AGENTS.md · 多 LLM 协作规矩

1. **`main` 分支保持稳定可用**：不要直接提交到 `main`（已装 `pre-commit` 护栏）。修 bug 或试新功能先开 `fix/<名>` 或 `exp/<名>` 分支。
2. **跨区协作与 `ISSUES.md`**：接手时先看 `git branch` 和 [ISSUES.md](ISSUES.md) 中有无 `[待合并 -> 分支名]`。
3. **小步提交**：每次改动只做一件事，验证合并回 `main` 后删除临时分支。
4. **产物不进 Git**：`outputs/`、`.pytest_cache/` 等保持在 `.gitignore` 中。
