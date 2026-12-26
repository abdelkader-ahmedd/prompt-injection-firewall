"""Allow ``python -m prompt_injection_firewall ...``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
