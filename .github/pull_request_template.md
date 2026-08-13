## Summary

<!-- What does this change do, and why? -->

## Checklist

- [ ] `ruff check .` passes
- [ ] `ruff format --check .` passes
- [ ] `mypy src` passes
- [ ] `pytest --cov=hebron_log_analyzer` passes with no unexplained coverage drop
- [ ] `bandit -r src` reports no new issues
- [ ] Documentation updated if behavior, CLI options, or report schema changed
- [ ] No real/production log data, secrets, or internal identifiers included anywhere in the diff

## Test plan

<!-- How did you verify this change? Commands run, scenarios covered. -->
