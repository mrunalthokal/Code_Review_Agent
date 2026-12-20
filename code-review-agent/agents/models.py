from dataclasses import dataclass

SEVERITY = {"Critical": 25, "High": 15, "Medium": 7, "Low": 3}  # score penalty


@dataclass
class Finding:
    agent: str
    rule: str
    title: str
    severity: str
    line: int
    category: str
    advice: str
    example: str = ""
    snippet: str = ""
    id: str = ""
    explanation: str = ""
    references: tuple = ()


def health_score(findings):
    """Repeated findings of the same rule cost a third of the first one, so one noisy rule cannot zero the score."""
    seen, penalty = set(), 0
    for f in findings:
        weight = SEVERITY[f.severity]
        penalty += round(weight / 3) if f.rule in seen else weight
        seen.add(f.rule)
    return max(0, 100 - penalty)


def rating(score):
    return "Excellent" if score >= 90 else "Good" if score >= 75 else "Fair" if score >= 50 else "Poor"
