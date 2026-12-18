"""
Wspólny obiekt raportowania wyników i wyliczania punktów dla wszystkich 4 etapów audytu.
"""


class StageReport:
    """Zbiera wyniki [PASS], [FAIL] i [SKIP] oraz wylicza punkty w ramach jednego etapu."""

    def __init__(self, title: str, max_points: int, expected_checks: int | None = None) -> None:
        self.title = title
        self.max_points = max_points
        self.expected_checks = expected_checks
        self.passed = 0
        self.failed = 0
        self.skipped = 0

    def print_header(self) -> None:
        print(f"\n{'=' * 72}")
        print(f" {self.title} (maks. {self.max_points} pkt)")
        print(f"{'=' * 72}")

    def ok(self, label: str, detail: str = "") -> None:
        self.passed += 1
        suffix = f" ({detail})" if detail else ""
        print(f"  [PASS] {label}{suffix}")

    def fail(self, label: str, hint: str = "") -> None:
        self.failed += 1
        suffix = f"\n         -> {hint}" if hint else ""
        print(f"  [FAIL] {label}{suffix}")

    def skip(self, label: str, reason: str = "") -> None:
        self.skipped += 1
        suffix = f" ({reason})" if reason else ""
        print(f"  [SKIP] {label}{suffix}")

    def check(self, condition: bool, label: str, hint: str = "", detail: str = "") -> bool:
        """Skrót: raportuje PASS gdy warunek jest prawdziwy, albo FAIL ze wskazówką."""
        if condition:
            self.ok(label, detail=detail)
        else:
            self.fail(label, hint=hint)
        return condition

    @property
    def points(self) -> int:
        """Wylicza punkty etapu proporcjonalnie do zaliczonych kontroli (0..max_points)."""
        if self.passed == 0:
            return 0
        denom = max(self.passed + self.failed, self.expected_checks or 0)
        if denom == 0:
            return 0
        if self.failed == 0 and self.passed >= denom:
            return self.max_points
        return min(self.max_points - 1, round(self.max_points * self.passed / denom))

    @property
    def status_label(self) -> str:
        if self.failed > 0:
            word = "błąd" if self.failed == 1 else ("błędy" if 2 <= self.failed % 10 <= 4 and not 12 <= self.failed % 100 <= 14 else "błędów")
            return f"FAIL ({self.failed} {word})"
        if self.passed == 0 and self.skipped > 0:
            return "SKIP (nie uruchomiono)"
        if self.expected_checks and self.passed < self.expected_checks:
            return "SKIP (niepełny przebieg)"
        return "PASS"
