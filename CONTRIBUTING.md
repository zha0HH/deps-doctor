# Contributing to Deps Doctor

Contributions are welcome! Deps Doctor is designed to be extended with new parsers, checkers, and ecosystem support.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your-username/deps-doctor.git`
3. Install dev dependencies: `pip install -e ".[dev]"`
4. Run tests: `pytest`
5. Create a branch: `git checkout -b feature/your-feature`

## Adding a New Parser

Create a new file in `deps_doctor/parsers/` that returns a list of `Dependency` objects:

```python
from deps_doctor.scanner import Dependency

def parse_your_format(project_root):
    deps = []
    # ... parsing logic ...
    deps.append(Dependency(
        name=name,
        version=version,
        ecosystem="your_eco",
        file_path=relative_path,
    ))
    return deps
```

Then wire it into `deps_doctor/parsers/__init__.py` and the Scanner's ecosystem detection.

## Adding a New Checker

Create a file in `deps_doctor/checkers/` with a `check(deps)` method returning `list[Finding]`.

## Code Standards

- Type hints required on all functions
- Docstrings for all public functions
- Line length: 100 characters
- Run `ruff check .` before submitting
- Write tests for new parsers and checkers

## Commit Messages

- `feat: add Rust parser` — new feature
- `fix: correct license detection for npm` — bug fix
- `test: add parser edge case tests` — tests
- `docs: update ecosystem support table` — documentation

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
