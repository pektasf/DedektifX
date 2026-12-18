# Contributing

Thanks for considering a contribution to DedektifX.

## Before opening a pull request

1. Open an issue describing the bug or proposed change.
2. Keep changes focused and explain the user-visible impact.
3. Do not commit real network inventories, logs, packet captures, credentials, or personal data. Use synthetic examples only.
4. Do not test active network-control features against networks or devices without explicit authorization.
5. Include tests or clear manual verification steps where practical.
6. Update the README when behavior, dependencies, or setup instructions change.

## Pull requests

- Use a descriptive title.
- Explain the motivation and the approach.
- List the checks you ran and any limitations.
- Keep unrelated formatting or refactoring out of focused fixes.

## Development setup

```bash
python -m venv .venv
python -m pip install -r requirements.txt
```

The application is primarily designed for Windows. Some packet-capture and network-control features require Npcap and elevated privileges.
