"""Planning only. Exact unconditional power for a paired, two-sided sign test.

Independent companies. Each yields a win, a loss or a tie. The conditional
critical region depends on the number of discordant pairs. Count only
rejections in the direction of the candidate. No imputation of missing pairs.
"""
from math import comb, fsum


def critical(d, alpha):
    """Smallest winning count for rejection, d+1 if impossible."""
    numerator = 0
    for losses in range(d // 2 + 1):
        numerator += comb(d, losses)
        if 2 * numerator / (1 << d) > alpha:
            return d - losses + 1
    raise ArithmeticError("invalid critical region")


def power_curve(win, loss, alpha=0.05, limit=500):
    if not (0 < alpha < 1 and 0 <= loss < win <= 1 and win + loss <= 1):
        raise ValueError("invalid probabilities")
    # P(discordance count = d) and P(win count = k | d) via binomial recurrences.
    discordance, q = win + loss, win / (win + loss)
    count, wins, reject = [1.0], [1.0], [0.0]

    def step(p, prob):
        return [x * (1 - prob) + y * prob for x, y in zip(p + [0.0], [0.0] + p)]

    for n in range(1, limit + 1):
        count = step(count, discordance)
        wins = step(wins, q)
        reject.append(fsum(wins[critical(n, alpha):]))
        yield n, fsum(x * y for x, y in zip(count, reject))


if __name__ == "__main__":
    for win, loss in [(0.20, 0.05), (0.15, 0.05), (0.25, 0.10)]:
        for alpha in [0.05, 0.025]:
            result = next(((n, round(p, 5)) for n, p in power_curve(win, loss, alpha) if p >= .8), None)
            print("win", win, "loss", loss, "alpha", alpha, "first (n, power)", result)
